# Optional mutual TLS for management HTTPS (IC-03)

IronCell's HTTPS management listener is disabled by default. In addition to
enabling the listener and setting an explicit address, an operator may require
client certificates signed by a dedicated client CA.

In `/etc/ironcell/config.toml`, under the existing `[api]` section:

```toml
[api]
listen_tcp = true
tcp_addr = "127.0.0.1:9443"
tls_cert = "/etc/ironcell/tls/cert.pem"
tls_key = "/etc/ironcell/tls/key.pem"
client_ca_cert = "/etc/ironcell/tls/client-ca.pem"
```

The optional `client_ca_cert` is a PEM trust bundle containing the dedicated
client CA certificate(s), not the client's private key or the server's
automatically generated certificate. With this setting and HTTPS enabled,
IronCell validates the client's certificate chain, validity, client-auth
purpose and proof of private-key possession before serving HTTP. A missing,
empty, invalid, or malformed configured CA bundle prevents daemon startup
rather than falling back to ordinary HTTPS. Omit the setting for the
backward-compatible server-authenticated HTTPS transport.

Use your organization’s certificate authority or a dedicated private CA;
keep its signing key offline/protected and issue individual short-lived
client certificates with the `clientAuth` extended key usage. Each client
keeps its own private key (for example mode 0600) and a certificate chain
starting with its leaf. IronCell does not generate client identities or
export the CA signing key. Changing the trust bundle requires a controlled
daemon restart; no unauthenticated remote enrollment is exposed.

## CLI and TUI

Obtain the server certificate SHA-256 fingerprint through an independently
trusted channel. Supply both client PEM files and the explicit server pin;
the existing bearer token or scoped credential remains required.

```sh
export IRONCELL_TOKEN='<your existing bearer token>'
ironcellctl --api-url https://management.example:9443 \
  --tls-pin '<trusted server fingerprint>' \
  --client-cert ./client-chain.pem --client-key ./client.key status
```

The same `--tls-pin`, `--client-cert`, and `--client-key` options are available
on `ironcell-tui`. Their environment variables are `IRONCELL_TLS_PIN`,
`IRONCELL_CLIENT_CERT`, and `IRONCELL_CLIENT_KEY`. The client certificate and
key must be supplied together, only for HTTPS, and with an explicit server
fingerprint. The key must be an unencrypted PEM PKCS#8, PKCS#1 RSA or SEC1 EC
private key. Both files must contain only the expected PEM blocks; encrypted
keys, malformed or mixed files, and multiple private keys are rejected.

The normal HTTPS client without a client certificate still supports existing
CA-based or pinned server authentication. Local Unix-socket management is
unchanged and does not use mTLS.

## Limits

mTLS adds independent authentication of the transport, not a new identity
or role mapping. A valid client certificate alone grants no API privileges:
Bearer token validation, roles, expiry and revocation still apply. The
certificate CN/SAN is not interpreted as an authorization principal. The
server verifies the configured trust bundle on new TLS connections and
disables TLS session resumption in mTLS mode. It does not currently implement
client-certificate CRL/OCSP checking or hot reload. To revoke access to an
issued certificate, rotate the trusted client CA as needed and restart;
revoke its bearer credential independently. Do not equate this optional
mode with project-level authorization.
