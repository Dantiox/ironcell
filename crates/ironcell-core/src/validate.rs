// SPDX-License-Identifier: AGPL-3.0-only
//! Strict input validation preventing command injection, path traversal, and reserved port hijack.

use crate::config::DEFAULT_API_PORT;
use crate::types::PortMapping;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("invalid identifier '{0}': must be 1..=48 chars of [a-z0-9-] starting with alphanumeric")]
    InvalidName(String),
    #[error("invalid container image reference '{0}'")]
    InvalidImage(String),
    #[error("invalid environment variable key '{0}'")]
    InvalidEnvKey(String),
    #[error("invalid port mapping: {0}")]
    InvalidPort(String),
}

fn is_valid_slug(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn validate_cell_name(name: &str) -> Result<(), ValidationError> {
    if is_valid_slug(name) {
        Ok(())
    } else {
        Err(ValidationError::InvalidName(name.to_string()))
    }
}

pub fn validate_container_name(name: &str) -> Result<(), ValidationError> {
    if is_valid_slug(name) {
        Ok(())
    } else {
        Err(ValidationError::InvalidName(name.to_string()))
    }
}

pub fn validate_container_image(image: &str) -> Result<(), ValidationError> {
    let trimmed = image.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('-') {
        return Err(ValidationError::InvalidImage(image.to_string()));
    }
    let ok = trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':' | b'@')
    });
    if ok {
        Ok(())
    } else {
        Err(ValidationError::InvalidImage(image.to_string()))
    }
}

pub fn validate_env_key(key: &str) -> Result<(), ValidationError> {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(ValidationError::InvalidEnvKey(key.to_string()));
    }
    if !bytes[0].is_ascii_alphabetic() && bytes[0] != b'_' {
        return Err(ValidationError::InvalidEnvKey(key.to_string()));
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        Ok(())
    } else {
        Err(ValidationError::InvalidEnvKey(key.to_string()))
    }
}

pub fn validate_port_mapping(port: &PortMapping, reserved_api_port: u16) -> Result<(), ValidationError> {
    if port.host_port == 0 || port.container_port == 0 {
        return Err(ValidationError::InvalidPort("port 0 is not allowed".to_string()));
    }
    if port.host_port == reserved_api_port || port.host_port == DEFAULT_API_PORT {
        return Err(ValidationError::InvalidPort(format!(
            "host port {} is reserved for IronCell API",
            port.host_port
        )));
    }
    if port.protocol != "tcp" && port.protocol != "udp" {
        return Err(ValidationError::InvalidPort(format!(
            "unsupported protocol '{}', expected tcp or udp",
            port.protocol
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_shell_chars() {
        assert!(validate_cell_name("../etc").is_err());
        assert!(validate_cell_name("cell;id").is_err());
        assert!(validate_cell_name("-flag").is_err());
        assert!(validate_cell_name("shared-1").is_ok());

        assert!(validate_container_image("--privileged").is_err());
        assert!(validate_container_image("nginx:alpine;rm -rf /").is_err());
        assert!(validate_container_image("docker.io/library/nginx:alpine").is_ok());

        assert!(validate_env_key("GOOD_KEY_1").is_ok());
        assert!(validate_env_key("BAD-KEY").is_err());

        let reserved = PortMapping {
            host_port: DEFAULT_API_PORT,
            container_port: 80,
            protocol: "tcp".to_string(),
        };
        assert!(validate_port_mapping(&reserved, DEFAULT_API_PORT).is_err());
    }
}
