// SPDX-License-Identifier: AGPL-3.0-only
//! Strict PEM framing for TLS material. rustls-pemfile ordinarily skips
//! unrelated labels and text; credentials must never silently ignore a
//! malformed or unexpected block.

use anyhow::{bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::Item;
use std::io::Read;
use std::path::Path;

const MAX_PEM_BYTES: u64 = 1024 * 1024;

fn read_items(path: &Path, labels: &[&str]) -> Result<Vec<Item>> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("inspect PEM {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_file(),
        "PEM path must be a regular file: {}",
        path.display()
    );
    anyhow::ensure!(metadata.len() <= MAX_PEM_BYTES, "PEM file exceeds 1 MiB");
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("open PEM {}", path.display()))?
        .take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read PEM file")?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_PEM_BYTES,
        "PEM file exceeds 1 MiB"
    );

    let count = validate_framing(&bytes, labels)?;
    let items = rustls_pemfile::read_all(&mut std::io::Cursor::new(bytes))
        .collect::<Result<Vec<_>, _>>()
        .context("parse PEM material")?;
    anyhow::ensure!(
        items.len() == count,
        "PEM parser did not consume every block"
    );
    Ok(items)
}

fn validate_framing(bytes: &[u8], labels: &[&str]) -> Result<usize> {
    let text = std::str::from_utf8(bytes).context("PEM file is not ASCII text")?;
    anyhow::ensure!(text.is_ascii(), "PEM file is not ASCII text");
    let mut open: Option<&str> = None;
    let mut count = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(label) = open {
            if line
                .strip_prefix("-----END ")
                .and_then(|s| s.strip_suffix("-----"))
                == Some(label)
            {
                open = None;
                count += 1;
            } else {
                anyhow::ensure!(
                    line.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
                    "invalid PEM payload"
                );
            }
        } else {
            let label = line
                .strip_prefix("-----BEGIN ")
                .and_then(|s| s.strip_suffix("-----"))
                .context("unexpected text outside PEM block")?;
            anyhow::ensure!(labels.contains(&label), "unexpected PEM block type");
            open = Some(label);
        }
    }
    anyhow::ensure!(open.is_none(), "unterminated PEM block");
    anyhow::ensure!(count > 0, "empty PEM file");
    Ok(count)
}

/// Read an all-certificate PEM chain or CA bundle; reject other material.
pub fn read_certificates_pem(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    read_items(path, &["CERTIFICATE"])?
        .into_iter()
        .map(|item| match item {
            Item::X509Certificate(cert) => Ok(cert),
            _ => bail!("expected a certificate-only PEM file"),
        })
        .collect()
}

/// Only one unencrypted key is permitted; rustls verifies the key/cert pair.
pub(crate) fn read_private_key_pem(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut items = read_items(path, &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])?;
    anyhow::ensure!(items.len() == 1, "expected exactly one private key");
    match items.pop().context("missing private key")? {
        Item::Pkcs1Key(key) => Ok(key.into()),
        Item::Pkcs8Key(key) => Ok(key.into()),
        Item::Sec1Key(key) => Ok(key.into()),
        _ => bail!("unsupported private key type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pem_framing_requires_complete_expected_blocks() {
        let cert = b"-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----\r\n";
        assert_eq!(validate_framing(cert, &["CERTIFICATE"]).unwrap(), 1);
        let twice = [cert.as_slice(), cert.as_slice()].concat();
        assert_eq!(validate_framing(&twice, &["CERTIFICATE"]).unwrap(), 2);
        for bad in [
            b"".as_slice(),
            b"garbage\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n",
            b"-----BEGIN CERTIFICATE-----\nA-AA\n-----END CERTIFICATE-----\n",
        ] {
            assert!(validate_framing(bad, &["CERTIFICATE"]).is_err());
        }
    }
}
