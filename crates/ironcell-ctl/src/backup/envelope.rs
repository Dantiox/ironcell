// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only ciphertext transport checks. Parsing packet framing and comparing
//! an independently trusted SHA-256 cannot verify authentication tags or
//! disclose anything about the decrypted archive, recipient key or recovery.
use super::*;
use std::io::BufReader;

const RECIPIENT_LIMIT: u64 = 256 * 1024;
const HEADROOM: u64 = 64 * 1024 * 1024 + MAX_MANIFEST_BYTES;
pub(in super::super) const DEFAULT_MAX_CIPHERTEXT_BYTES: u64 =
    DEFAULT_MAX_BYTES + DEFAULT_MAX_BYTES / 100 + HEADROOM;
const HARD_MAX_CIPHERTEXT_BYTES: u64 = HARD_MAX_BYTES + HARD_MAX_BYTES / 100 + HEADROOM;

#[derive(Clone, Copy)]
struct Length {
    bytes: u64,
    partial: bool,
}

fn new_length(input: &mut impl Read) -> Result<Length> {
    let mut octet = [0];
    input.read_exact(&mut octet)?;
    let first = octet[0];
    let (bytes, partial) = match first {
        0..=191 => (u64::from(first), false),
        192..=223 => {
            input.read_exact(&mut octet)?;
            (
                ((u64::from(first) - 192) << 8) + u64::from(octet[0]) + 192,
                false,
            )
        }
        255 => {
            let mut size = [0; 4];
            input.read_exact(&mut size)?;
            (u64::from(u32::from_be_bytes(size)), false)
        }
        _ => (1u64 << (first & 31), true),
    };
    Ok(Length { bytes, partial })
}

fn header(input: &mut impl Read) -> Result<(u8, Length)> {
    let mut octet = [0];
    input.read_exact(&mut octet)?;
    let first = octet[0];
    ensure!(first & 128 != 0, "invalid encrypted packet header");
    if first & 64 != 0 {
        return Ok((first & 63, new_length(input)?));
    }
    let bytes = match first & 3 {
        0 => {
            input.read_exact(&mut octet)?;
            u64::from(octet[0])
        }
        1 => {
            let mut size = [0; 2];
            input.read_exact(&mut size)?;
            u64::from(u16::from_be_bytes(size))
        }
        2 => {
            let mut size = [0; 4];
            input.read_exact(&mut size)?;
            u64::from(u32::from_be_bytes(size))
        }
        _ => bail!("indeterminate encrypted packet length is not supported"),
    };
    Ok((
        (first >> 2) & 15,
        Length {
            bytes,
            partial: false,
        },
    ))
}

/// Bound every read by the opened file's observed length, hash all bytes
/// consumed by the framing parser (including continuation lengths), and
/// avoid section-sized allocations. Successful parsing must consume EOF.
struct Input<R> {
    inner: R,
    remaining: u64,
    hash: Sha256,
}

impl<R: Read> Read for Input<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let cap = self.remaining.min(out.len() as u64) as usize;
        let n = self.inner.read(&mut out[..cap])?;
        self.remaining -= n as u64;
        self.hash.update(&out[..n]);
        Ok(n)
    }
}

impl<R: Read> Input<R> {
    fn skip(&mut self, count: u64, buffer: &mut [u8]) -> Result<()> {
        ensure!(count <= self.remaining, "encrypted packet is truncated");
        let mut left = count;
        while left > 0 {
            let size = left.min(buffer.len() as u64) as usize;
            self.read_exact(&mut buffer[..size])?;
            left -= size as u64;
        }
        Ok(())
    }
}

fn envelope(input: &mut Input<impl Read>) -> Result<&'static str> {
    let (tag, len) = header(input)?;
    ensure!(
        tag == 1 && !len.partial && (11..=RECIPIENT_LIMIT).contains(&len.bytes),
        "encrypted archive must start with exactly one bounded public-recipient session key packet"
    );
    let mut buffer = vec![0; 1024 * 1024];
    let mut version = [0];
    input.read_exact(&mut version)?;
    ensure!(
        matches!(version[0], 3 | 6),
        "unsupported public-recipient session key packet version"
    );
    input.skip(len.bytes - 1, &mut buffer)?;

    // Both version-1 tag-20 GnuPG and version-2 tag-18 SEIPD AEAD
    // formats store version, cipher, AEAD mode and chunk-size octets.
    // These are claims in the ciphertext header, not authenticated facts.
    let (tag, mut len) = header(input)?;
    ensure!(len.bytes >= 4, "encrypted data packet header is truncated");
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let (form, minimum) = match (tag, prefix[0], prefix[1], prefix[2]) {
        (20, 1, 9, 2) if prefix[3] <= 56 => ("openpgp_tag20_v1_aes256_ocb", 4 + 15 + 16),
        (18, 2, 9, 2) if prefix[3] <= 16 => ("openpgp_tag18_v2_aes256_ocb", 4 + 32 + 16),
        _ => bail!("ciphertext does not declare supported AES-256 OCB AEAD framing"),
    };
    // These fixed-format packets have a nonce/salt and at least a final
    // tag. Check minimum framing only, not encrypted content or tag validity.
    let mut total = len.bytes;
    let mut consumed = 4;
    loop {
        // Restrict streaming partials to chunks >=512 bytes, as emitted
        // by the supported GNU utilities, to reject pathological tiny
        // continuation chains. A definite terminating chunk may be zero.
        ensure!(
            !len.partial || len.bytes >= 512,
            "unsupported small encrypted partial-body chunk"
        );
        input.skip(len.bytes - consumed, &mut buffer)?;
        if !len.partial {
            break;
        }
        len = new_length(input).context("missing terminating encrypted packet length")?;
        total = total
            .checked_add(len.bytes)
            .context("encrypted packet size overflow")?;
        consumed = 0;
    }
    ensure!(
        total >= minimum,
        "encrypted data packet has insufficient nonce/salt/tag framing"
    );
    ensure!(
        input.remaining == 0,
        "encrypted archive has unexpected trailing packets or bytes"
    );
    Ok(form)
}

#[derive(Serialize)]
pub(in super::super) struct EnvelopeReport {
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub ciphertext_digest_matched_independent_value: bool,
    pub packet_framing_checked: bool,
    pub declared_encryption: &'static str,
    pub aead_authentication_verified: bool,
    pub recipient_key_verified: bool,
    pub plaintext_verified: bool,
    pub restore_authorized: bool,
}

pub(in super::super) fn verify_encrypted(
    archive: &Path,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<EnvelopeReport> {
    ensure!(
        (1..=HARD_MAX_CIPHERTEXT_BYTES).contains(&max_bytes),
        "ciphertext max-bytes outside supported bound (hard maximum {HARD_MAX_CIPHERTEXT_BYTES})"
    );
    let expected = expected_sha256.to_ascii_lowercase();
    ensure!(
        lowercase_sha256(&expected),
        "expected-sha256 must contain exactly 64 hexadecimal characters"
    );
    ensure!(
        archive.is_absolute(),
        "encrypted archive path must be absolute"
    );
    let parent = archive
        .parent()
        .context("missing encrypted archive parent")?;
    let name = archive
        .file_name()
        .and_then(OsStr::to_str)
        .context("invalid encrypted archive filename")?;
    let dir = Directory::open_absolute(parent, true, None)?;
    dir.require_local_filesystem()?;
    let dir_stat = dir.0.metadata()?;
    let file = dir.regular(name)?;
    Directory::require_local_file(&file)?;
    let before = file.metadata()?;
    let size = before.len();
    ensure!(
        (1..=max_bytes).contains(&size),
        "encrypted archive empty or exceeds selected ciphertext byte bound"
    );

    let mut input = Input {
        inner: BufReader::with_capacity(1024 * 1024, &file),
        remaining: size,
        hash: Sha256::new(),
    };
    let form = envelope(&mut input).context("invalid encrypted archive framing")?;
    let mut tail = [0];
    ensure!(
        input.inner.read(&mut tail)? == 0 && stable(&before, &file.metadata()?),
        "encrypted archive changed during verification"
    );
    let digest = hex::encode(input.hash.finalize());
    ensure!(
        digest == expected,
        "encrypted archive SHA-256 does not match independently supplied digest"
    );
    let current = Directory::open_absolute(parent, true, None)?;
    ensure!(
        same_inode(&dir_stat, &current.0.metadata()?)
            && stable(&before, &current.regular(name)?.metadata()?),
        "encrypted archive path changed during verification"
    );
    Ok(EnvelopeReport {
        ciphertext_sha256: digest,
        ciphertext_bytes: size,
        ciphertext_digest_matched_independent_value: true,
        packet_framing_checked: true,
        declared_encryption: form,
        aead_authentication_verified: false,
        recipient_key_verified: false,
        plaintext_verified: false,
        restore_authorized: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix() -> Vec<u8> {
        // Synthetic framing; these bytes are intentionally not a key.
        let mut bytes = vec![0xc1, 11, 3];
        bytes.extend([0; 10]);
        bytes
    }
    fn parse(bytes: &[u8]) -> Result<&'static str> {
        envelope(&mut Input {
            inner: bytes,
            remaining: bytes.len() as u64,
            hash: Sha256::new(),
        })
    }

    #[test]
    fn exact_definite_and_partial_framing_not_authentication() {
        let mut definite = prefix();
        definite.extend([0xd4, 35, 1, 9, 2, 16]);
        definite.extend([0; 31]);
        assert_eq!(parse(&definite).unwrap(), "openpgp_tag20_v1_aes256_ocb");
        let mut v2 = prefix();
        v2.extend([0xd2, 52, 2, 9, 2, 16]);
        v2.extend([0; 48]);
        assert_eq!(parse(&v2).unwrap(), "openpgp_tag18_v2_aes256_ocb");
        let mut partial = prefix();
        partial.extend([0xd4, 233, 1, 9, 2, 16]); // 512 byte first body
        partial.extend([0; 508]);
        partial.push(233); // 512 byte continuation
        partial.extend([0; 512]);
        partial.push(3); // definite terminal length
        partial.extend([0; 3]);
        assert!(parse(&partial).is_ok());
        let mut missing_terminal = partial.clone();
        missing_terminal.truncate(missing_terminal.len() - 4);
        assert!(parse(&missing_terminal).is_err());
        let mut truncated = partial.clone();
        truncated.pop();
        assert!(parse(&truncated).is_err());
        partial.push(0);
        assert!(parse(&partial).is_err());
        definite[15] = 2; // unsupported tag20 version
        assert!(parse(&definite).is_err());
        v2[15] = 1; // MDC
        assert!(parse(&v2).is_err());
        let mut too_small = prefix();
        too_small.extend([0xd4, 4, 1, 9, 2, 16]);
        assert!(parse(&too_small).is_err());
        let mut oversized = prefix();
        oversized.extend([0xd4, 255, 255, 255, 255, 255, 1, 9, 2, 16]);
        assert!(parse(&oversized).is_err());
        let mut multiple = prefix();
        multiple.extend(prefix());
        assert!(parse(&multiple).is_err());
    }
}
