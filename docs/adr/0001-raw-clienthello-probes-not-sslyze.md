# Raw ClientHello probes in pure-Python stdlib, not sslyze or Go

All checks run from one engine: we build ClientHello bytes ourselves, send them over a plain socket, and classify the first record the server sends back (ServerHello, HelloRetryRequest or Alert). The local OpenSSL (3.0.x) cannot offer ML-KEM groups, so the PQC checks need raw probes anyway, and the same engine handles protocol-version detection.

The one exception is the certificate check. In TLS 1.3 the certificate is encrypted, so reading it needs a full handshake. That check uses stdlib `ssl`, and so it inherits the local OpenSSL's limits: it can't handshake with a Target that serves only a PQC Certificate.

## Considered Options

- **Wrap sslyze**: rejected. It adds a heavy dependency (nassl, which bundles old OpenSSL builds), it can't probe PQC groups, and it would split the tool into two code paths.
- **Go `crypto/tls`**: rejected. It supports X25519MLKEM768 but can't negotiate SSLv3, TLS 1.0 or TLS 1.1, so it can't detect deprecated protocols.
