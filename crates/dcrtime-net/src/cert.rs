// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Self-signed TLS certificate generation via `dcroxide-certgen`.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use dcroxide_certgen::{CertEnv, Curve, new_tls_cert_pair};

/// Ten years in seconds (matching upstream `util/cert.go`).
const TEN_YEARS_SECS: i64 = 10 * 365 * 24 * 60 * 60;

struct OsCertEnv;

impl OsCertEnv {
    fn random_bytes(len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        getrandom::fill(&mut buf).expect("OS CSPRNG");
        buf
    }

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn random_serial() -> Vec<u8> {
        let mut b = Self::random_bytes(16);
        b[0] &= 0x7f;
        if b.iter().all(|&x| x == 0) {
            b[15] = 1;
        }
        b
    }
}

impl CertEnv for OsCertEnv {
    fn now_unix(&mut self) -> i64 {
        Self::now_secs()
    }

    fn ed25519_seed(&mut self) -> [u8; 32] {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS CSPRNG");
        seed
    }

    fn ec_private_scalar(&mut self, curve: Curve) -> Vec<u8> {
        match curve {
            Curve::P256 => Self::random_bytes(32),
            Curve::P384 => Self::random_bytes(48),
            Curve::P521 => Self::random_bytes(66),
        }
    }

    fn serial_bytes(&mut self) -> Vec<u8> {
        Self::random_serial()
    }

    fn hostname(&mut self) -> Result<String, String> {
        if let Ok(name) = std::env::var("HOSTNAME") {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        if let Ok(raw) = fs::read_to_string("/etc/hostname") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        Ok("localhost".to_string())
    }

    fn interface_addrs(&mut self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

/// Generates a P-521 self-signed TLS certificate and private key pair in PEM
/// format, matching upstream `util.GenCertPair`.
///
/// The private key is written with `0600` permissions on Unix. If writing the
/// private key fails, the certificate file is removed before returning.
///
/// # Errors
///
/// Returns an error if certificate generation or file I/O fails.
pub fn gen_cert_pair(
    org: &str,
    cert_file: &Path,
    key_file: &Path,
    extra_hosts: &[String],
) -> Result<(), String> {
    let mut env = OsCertEnv;
    let valid_until = OsCertEnv::now_secs().saturating_add(TEN_YEARS_SECS);
    let pair = new_tls_cert_pair(&mut env, Curve::P521, org, valid_until, extra_hosts)?;

    if let Some(parent) = cert_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create cert directory {}: {err}", parent.display()))?;
    }
    if let Some(parent) = key_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create key directory {}: {err}", parent.display()))?;
    }

    fs::write(cert_file, &pair.cert)
        .map_err(|err| format!("write cert {}: {err}", cert_file.display()))?;

    if let Err(err) = write_private_file(key_file, &pair.key) {
        let _ = fs::remove_file(cert_file);
        return Err(err);
    }

    Ok(())
}

/// Generates a P-521 self-signed TLS certificate and private key pair in memory.
///
/// # Errors
///
/// Returns an error if certificate generation fails.
pub fn gen_cert_pair_pem(org: &str, extra_hosts: &[String]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut env = OsCertEnv;
    let valid_until = OsCertEnv::now_secs().saturating_add(TEN_YEARS_SECS);
    let pair = new_tls_cert_pair(&mut env, Curve::P521, org, valid_until, extra_hosts)?;
    Ok((pair.cert, pair.key))
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("open key {}: {err}", path.display()))?;
        f.write_all(data)
            .map_err(|err| format!("write key {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::File::create(path)
            .map_err(|err| format!("create key {}: {err}", path.display()))?;
        f.write_all(data)
            .map_err(|err| format!("write key {}: {err}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_writes_p521_cert_pair() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("https.cert");
        let key_path = tmp.path().join("https.key");
        gen_cert_pair("dcrtimed", &cert_path, &key_path, &[]).expect("gen cert pair");

        let cert_pem = fs::read(&cert_path).expect("read cert");
        let key_pem = fs::read(&key_path).expect("read key");
        assert!(
            std::str::from_utf8(&cert_pem)
                .expect("utf8")
                .contains("BEGIN CERTIFICATE")
        );
        assert!(
            std::str::from_utf8(&key_pem)
                .expect("utf8")
                .contains("BEGIN EC PRIVATE KEY")
        );

        let _srv = crate::tls::build_https_server_tls_config(&cert_pem, &key_pem)
            .expect("build server tls config from generated P-521 pair");
    }
}
