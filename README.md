# pqcscan

`pqcscan` is a small scanner, similar to sslyze, that checks how ready a TLS service is for post-quantum cryptography (PQC).

For each Target (`host[:port]`) it checks:

- **Protocol versions.** It reports SSLv3, TLS 1.0 and TLS 1.1 as Deprecated Protocols. It reports TLS 1.2 as a Quantum-Vulnerable Protocol: TLS 1.2 can only use classical key exchange, so recorded traffic can be decrypted later by a quantum computer ("harvest now, decrypt later"). PQC key exchange requires TLS 1.3.
- **PQC key exchange (ML-KEM, FIPS 203).** It tests each group separately:

  | Group | Kind |
  |---|---|
  | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | Hybrid ML-KEM |
  | MLKEM512, MLKEM768, MLKEM1024 | Pure ML-KEM |
  | X25519Kyber768Draft00 | Obsolete pre-standard Kyber draft |

- **PQC certificates (ML-DSA, FIPS 204, and SLH-DSA, FIPS 205).** It reports the key algorithm and signature algorithm of the server's certificate.

Every check sends its own ClientHello. The scanner doesn't rely on the local OpenSSL to support ML-KEM.

## Requirements

- Python 3.10 or later. It uses only the standard library, so there is nothing to install.

## Usage

```sh
./pqcscan.py example.com                      # port defaults to 443
./pqcscan.py example.com:8443 10.0.0.5 [::1]:443
./pqcscan.py -f targets.txt                   # one target per line; lines starting with # are ignored
./pqcscan.py example.com --json               # machine-readable output
./pqcscan.py example.com --timeout 3          # seconds per connection (default 5)
```

Example output:

```
== cloudflare.com:443 ==

  | Protocol | Supported (yes/no) |
  |----------|--------------------|
  | SSLv3    | no                 |
  | TLS 1.0  | yes                |
  | TLS 1.1  | yes                |
  | TLS 1.2  | yes                |
  | TLS 1.3  | yes                |

  | Post-Quantum Cryptography algorithm | Supported (yes/no) |
  |-------------------------------------|--------------------|
  | X25519MLKEM768                      | yes                |
  | SecP256r1MLKEM768                   | no                 |
  | SecP384r1MLKEM1024                  | no                 |
  | MLKEM512                            | no                 |
  | MLKEM768                            | no                 |
  | MLKEM1024                           | no                 |
  | X25519Kyber768Draft00               | yes                |

  [FAIL] Deprecated Protocol enabled: TLS 1.0
  [FAIL] Deprecated Protocol enabled: TLS 1.1
  [WARN] Quantum-Vulnerable Protocol enabled: TLS 1.2 (classical key exchange only)
  [INFO] Post-Quantum Cryptography key exchange: X25519MLKEM768
  [INFO] Classical (no ML-DSA/SLH-DSA) certificate: key ecPublicKey, signed with ecdsa-with-SHA256
```

### Severities

| Severity | When |
|---|---|
| FAIL | A Deprecated Protocol is enabled, TLS 1.3 is unsupported, no ML-KEM group is supported, or the Target can't be scanned |
| WARN | TLS 1.2 is enabled, or the only PQC group supported is the obsolete Kyber draft |
| INFO | Lists the PQC groups that are supported and the certificate's algorithms |

### Exit codes

`0` means no findings above INFO, `1` means at least one WARN, and `2` means at least one FAIL. The code reflects the worst result across all Targets, so you can use the tool as a CI gate.

## Tests

```sh
python3 -m unittest test_pqcscan
```
