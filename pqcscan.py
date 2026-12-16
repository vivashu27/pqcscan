#!/usr/bin/env python3
"""pqcscan: scan TLS Targets for Deprecated Protocols and post-quantum (PQC) key exchange.

Every check is a hand-built ClientHello; we classify only the server's first reply
(ServerHello / HelloRetryRequest / Alert). See docs/adr/0001.
"""
import ipaddress
import os
import socket
import ssl
from dataclasses import dataclass, field

VERSIONS = {"SSLv3": 0x0300, "TLS 1.0": 0x0301, "TLS 1.1": 0x0302, "TLS 1.2": 0x0303, "TLS 1.3": 0x0304}
KEM_GROUPS = {
    "X25519MLKEM768": 0x11EC, "SecP256r1MLKEM768": 0x11EB, "SecP384r1MLKEM1024": 0x11ED,
    "MLKEM512": 0x0200, "MLKEM768": 0x0201, "MLKEM1024": 0x0202,
    "X25519Kyber768Draft00": 0x6399,
}
OBSOLETE_DRAFTS = {"X25519Kyber768Draft00"}

CLASSIC_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x0100]  # x25519, secp256r1/384r1/521r1, ffdhe2048
SIGALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
# Broad classical list so any server that speaks the version finds a match. No TLS_FALLBACK_SCSV:
# it would make servers refuse our lower-version probes.
PRE_TLS13_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014,
                 0x009E, 0x009F, 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A, 0x0005,
                 0x0004, 0x00FF]
MAX_HANDSHAKE = 1 << 16


@dataclass
class Report:
    target: str
    protocols: dict[str, bool] = field(default_factory=dict)
    kem_groups: dict[str, bool] = field(default_factory=dict)
    certificate: dict | None = None
    error: str | None = None


# --- wire encoding -----------------------------------------------------------------------------

def _u16s(vals):
    return b"".join(v.to_bytes(2, "big") for v in vals)


def _vec(data, n=2):
    return len(data).to_bytes(n, "big") + data


def _ext(typ, body):
    return typ.to_bytes(2, "big") + _vec(body)


def client_hello(version: int, sni: str | None, groups: list[int] | None = None) -> bytes:
    tls13 = version == 0x0304
    exts = _ext(0, _vec(b"\x00" + _vec(sni.encode("idna")))) if sni else b""
    # The TLS 1.3 version probe also offers the KEM groups, so a PQC-only Target still answers.
    groups = groups or CLASSIC_GROUPS + (list(KEM_GROUPS.values()) if tls13 else [])
    exts += _ext(10, _vec(_u16s(groups)))
    exts += _ext(11, b"\x01\x00")
    if version >= 0x0303:  # RFC 5246: never send signature_algorithms to pre-1.2 stacks
        exts += _ext(13, _vec(_u16s(SIGALGS)))
    if tls13:
        exts += _ext(43, _vec(_u16s([0x0304]), 1))
        exts += _ext(51, _vec(b""))  # empty key_share: server must name its pick in a HelloRetryRequest
    body = (_u16s([min(version, 0x0303)]) + os.urandom(32) + _vec(os.urandom(32) if tls13 else b"", 1)
            + _vec(_u16s(TLS13_SUITES if tls13 else PRE_TLS13_SUITES)) + b"\x01\x00" + _vec(exts))
    return b"\x16" + _u16s([min(version, 0x0301)]) + _vec(b"\x01" + _vec(body, 3))


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed by peer")
        buf += chunk
    return buf


def _first_message(sock) -> tuple[int, bytes]:
    """(record content type, payload) of the server's first handshake message or alert."""
    hdr = _read_exact(sock, 5)
    typ, data = hdr[0], _read_exact(sock, int.from_bytes(hdr[3:5], "big"))
    while typ == 0x16 and (len(data) < 4 or len(data) < 4 + int.from_bytes(data[1:4], "big")):
        if len(data) > MAX_HANDSHAKE:
            raise ConnectionError("oversized handshake message")
        hdr = _read_exact(sock, 5)
        data += _read_exact(sock, int.from_bytes(hdr[3:5], "big"))
    return typ, data


def parse_server_hello(data: bytes) -> tuple[int, int | None] | None:
    """(negotiated version, key_share group) from a ServerHello/HelloRetryRequest, else None."""
    if data[0] != 2:
        return None
    data = data[:4 + int.from_bytes(data[1:4], "big")]  # old servers coalesce Certificate etc. after it
    version, p = int.from_bytes(data[4:6], "big"), 6 + 32
    p += 1 + data[p] + 3  # session id, cipher suite, compression
    group = None
    if p + 2 <= len(data):
        end, p = p + 2 + int.from_bytes(data[p:p + 2], "big"), p + 2
        while p + 4 <= end:
            typ, ln = int.from_bytes(data[p:p + 2], "big"), int.from_bytes(data[p + 2:p + 4], "big")
            body, p = data[p + 4:p + 4 + ln], p + 4 + ln
            if typ == 43:
                version = int.from_bytes(body[:2], "big")
            elif typ == 51:
                group = int.from_bytes(body[:2], "big")
    return version, group


def _probe(host, port, hello, timeout):
    # Connect errors propagate (Target unreachable); anything after send means "not supported".
    with socket.create_connection((host, port), timeout) as s:
        try:
            s.sendall(hello)
            typ, data = _first_message(s)
            return parse_server_hello(data) if typ == 0x16 else None
        except (OSError, IndexError):
            return None


# --- certificate -------------------------------------------------------------------------------

_SLH = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
        "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]
PQC_SIG_OIDS = {  # NIST CSOR sigAlgs arc, FIPS 204 / FIPS 205
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{20 + i}": f"SLH-DSA-{n}" for i, n in enumerate(_SLH)},
}
OID_NAMES = {
    **PQC_SIG_OIDS,
    "1.2.840.113549.1.1.1": "rsaEncryption", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.2.1": "ecPublicKey", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
}


def _der(data, p):
    """(tag, content start, content end) of the DER element at p."""
    tag, ln, p = data[p], data[p + 1], p + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln, p = int.from_bytes(data[p:p + n], "big"), p + n
    return tag, p, p + ln


def _children(data, el):
    p = el[1]
    while p < el[2]:
        child = _der(data, p)
        yield child
        p = child[2]


def _oid(b):
    subids, n = [], 0
    for x in b:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            subids.append(n)
            n = 0
    first = subids[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(map(str, head + subids[1:]))


def cert_algorithms(der: bytes) -> tuple[str, str]:
    """(subject public key algorithm, signature algorithm) names of an X.509 certificate."""
    def alg(algorithm_identifier):
        oid_el = next(_children(der, algorithm_identifier))
        oid = _oid(der[oid_el[1]:oid_el[2]])
        return OID_NAMES.get(oid, oid)
    tbs, sig_alg = list(_children(der, _der(der, 0)))[:2]
    fields = [c for c in _children(der, tbs) if c[0] != 0xA0]  # drop optional [0] version
    spki = fields[5]  # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    return alg(next(_children(der, spki))), alg(sig_alg)


def _certificate(host, port, sni, timeout) -> dict:
    # A classical handshake (local OpenSSL has no ML-DSA), so a PQC-only server lands in "error".
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED  # distro openssl.cnf may pin TLS 1.2
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        with socket.create_connection((host, port), timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=sni) as s:
            der = s.getpeercert(binary_form=True)
        key, sig = cert_algorithms(der)
    except (OSError, ValueError, IndexError, StopIteration) as e:
        return {"error": f"certificate unavailable via classical handshake: {e}"}
    return {"key_algorithm": key, "signature_algorithm": sig,
            "pqc": key in PQC_SIG_OIDS.values() or sig in PQC_SIG_OIDS.values()}


# --- scanning ----------------------------------------------------------------------------------

def parse_target(t: str) -> tuple[str, int]:
    host, sep, port = t.rpartition(":")
    if not sep or "]" in port or (":" in host and not host.startswith("[")):
        host, port = t, "443"  # no port, or a bare IPv6 address
    host = host.strip("[]")
    if not host or not port.isdigit() or not 0 < int(port) < 65536 or "/" in host:
        raise ValueError(f"bad target {t!r}: expected host[:port]")
    return host, int(port)


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def scan(target: str, timeout: float = 5.0) -> Report:
    host, port = parse_target(target)
    sni = None if _is_ip(host) else host
    r = Report(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
    try:
        for name, v in VERSIONS.items():
            res = _probe(host, port, client_hello(v, sni), timeout)
            r.protocols[name] = res is not None and res[0] == v
        for name, g in KEM_GROUPS.items():
            r.kem_groups[name] = r.protocols["TLS 1.3"] and \
                _probe(host, port, client_hello(0x0304, sni, [g]), timeout) == (0x0304, g)
        r.certificate = _certificate(host, port, sni, timeout)
    except OSError as e:
        r.error = f"unreachable: {e}"
    return r


# --- assessment --------------------------------------------------------------------------------

DEPRECATED = ("SSLv3", "TLS 1.0", "TLS 1.1")
SEVERITY_EXIT = {"FAIL": 2, "WARN": 1}


def assess(r: Report) -> list[tuple[str, str]]:
    """Findings as (severity, message); severities per GLOSSARY.md."""
    if r.error:
        return [("FAIL", f"scan error: {r.error}")]
    f = [("FAIL", f"Deprecated Protocol enabled: {v}") for v in DEPRECATED if r.protocols.get(v)]
    if r.protocols.get("TLS 1.2"):
        f.append(("WARN", "Quantum-Vulnerable Protocol enabled: TLS 1.2 (classical key exchange only)"))
    if not r.protocols.get("TLS 1.3"):
        f.append(("FAIL", "TLS 1.3 not supported: Post-Quantum Cryptography key exchange is impossible"))
    mlkem = [g for g, ok in r.kem_groups.items() if ok and g not in OBSOLETE_DRAFTS]
    drafts = [g for g, ok in r.kem_groups.items() if ok and g in OBSOLETE_DRAFTS]
    if mlkem:
        f.append(("INFO", f"Post-Quantum Cryptography key exchange: {', '.join(mlkem)}"))
    elif drafts:
        f.append(("WARN", f"Only obsolete draft Post-Quantum Cryptography key exchange: {', '.join(drafts)} (migrate to X25519MLKEM768)"))
    else:
        f.append(("FAIL", "No Post-Quantum Cryptography key exchange (ML-KEM) supported"))
    c = r.certificate
    if c and "error" in c:
        f.append(("INFO", c["error"]))
    elif c:
        kind = "Post-Quantum Cryptography" if c["pqc"] else "Classical (no ML-DSA/SLH-DSA)"
        f.append(("INFO", f"{kind} certificate: key {c['key_algorithm']}, signed with {c['signature_algorithm']}"))
    return f


def exit_code(findings) -> int:
    return max((SEVERITY_EXIT.get(s, 0) for s, _ in findings), default=0)


# --- CLI ---------------------------------------------------------------------------------------

COLORS = {"FAIL": "\033[31m", "WARN": "\033[33m", "INFO": "\033[36m"}


def _table(header: tuple[str, str], d: dict[str, bool]) -> list[str]:
    rows = [header] + [(k, "yes" if v else "no") for k, v in d.items()]
    w = [max(len(r[i]) for r in rows) for i in (0, 1)]
    line = lambda a, b: f"  | {a:<{w[0]}} | {b:<{w[1]}} |"
    return [line(*rows[0]), f"  |{'-' * (w[0] + 2)}|{'-' * (w[1] + 2)}|"] + [line(*r) for r in rows[1:]] + [""]


def render(r: Report, findings, color: bool) -> str:
    paint = lambda s: f"{COLORS[s]}{s}\033[0m" if color else s
    lines = [f"== {r.target} ==", ""]
    if r.protocols:
        lines += _table(("Protocol", "Supported (yes/no)"), r.protocols)
    if r.kem_groups:
        lines += _table(("Post-Quantum Cryptography algorithm", "Supported (yes/no)"), r.kem_groups)
    lines += [f"  [{paint(s)}] {m}" for s, m in findings]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    import json
    import sys
    ap = argparse.ArgumentParser(description="Scan TLS Targets for Deprecated Protocols and Post-Quantum Cryptography support.",
                                 epilog="Exit code: 0 clean, 1 WARN, 2 FAIL (worst over all targets).")
    ap.add_argument("targets", nargs="*", metavar="host[:port]")
    ap.add_argument("-f", "--file", type=argparse.FileType(), help="file with one target per line")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--timeout", type=float, default=5.0, help="seconds per connection (default 5)")
    a = ap.parse_args(argv)
    lines = [t.strip() for t in a.file] if a.file else []
    targets = a.targets + [t for t in lines if t and not t.startswith("#")]
    if not targets:
        ap.error("no targets given")
    try:
        for t in targets:
            parse_target(t)
    except ValueError as e:
        ap.error(str(e))
    results, worst = [], 0
    for t in targets:
        r = scan(t, a.timeout)
        findings = assess(r)
        worst = max(worst, exit_code(findings))
        if a.json:
            results.append({**vars(r), "findings": [{"severity": s, "message": m} for s, m in findings]})
        else:
            print(render(r, findings, sys.stdout.isatty()), flush=True)
    if a.json:
        print(json.dumps(results, indent=2))
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
