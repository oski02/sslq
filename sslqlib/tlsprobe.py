"""
Raw TLS probing without depending on the local OpenSSL version.

Techniques:
  * TLS 1.3 key-exchange group enumeration with an EMPTY key_share: a server
    that supports the single offered group must answer with a
    HelloRetryRequest naming it (RFC 8446 4.1.4); otherwise it alerts.
    No key material is generated, so ML-KEM groups can be probed from any
    Python version.
  * Protocol-version and cipher-category probes for TLS <= 1.2 by reading
    the ServerHello only (the handshake is never completed).
  * STARTTLS preambles for SMTP, IMAP, POP3, FTP, LDAP and PostgreSQL.
  * Certificate chain retrieval through the ssl module (verification off).
"""

import os
import socket
import ssl
import struct
import ipaddress
import subprocess
import shutil
import re
from typing import Dict, List, Optional, Tuple

# --------------------------------------------------------------------------
# Code points
# --------------------------------------------------------------------------

# TLS supported_groups (IANA "TLS Supported Groups" registry)
GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    # Post-quantum (FIPS 203 ML-KEM) - pure and hybrid
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    # Obsolete pre-standard Kyber draft code point
    0x6399: "X25519Kyber768Draft00",
}
PQC_GROUPS = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED}
DRAFT_GROUPS = {0x6399}
CLASSICAL_GROUPS = {0x0017, 0x0018, 0x0019, 0x001D, 0x001E, 0x0100, 0x0101, 0x0102}
# ML-KEM parameter set per group, used for CNSA 2.0 (requires ML-KEM-1024)
MLKEM_LEVEL = {0x0200: 512, 0x0201: 768, 0x0202: 1024, 0x11EB: 768, 0x11EC: 768, 0x11ED: 1024}

TLS13_SUITES = [0x1301, 0x1302, 0x1303]

SIG_ALGS = [
    0x0403, 0x0503, 0x0603,          # ecdsa_secp{256,384,521}r1
    0x0804, 0x0805, 0x0806,          # rsa_pss_rsae
    0x0809, 0x080A, 0x080B,          # rsa_pss_pss
    0x0807, 0x0808,                  # ed25519, ed448
    0x0904, 0x0905, 0x0906,          # ML-DSA-44/65/87 (draft-ietf-tls-mldsa)
    0x0401, 0x0501, 0x0601,          # rsa_pkcs1
    0x0201, 0x0203,                  # rsa_pkcs1_sha1, ecdsa_sha1 (legacy servers)
]

# Cipher-suite categories for TLS <= 1.2 (IANA values)
CIPHER_CATEGORIES = {
    "NULL": [0x0001, 0x0002, 0x003B, 0x002C, 0x002D, 0x002E, 0xC001, 0xC006, 0xC00B, 0xC010, 0xC015],
    "EXPORT": [0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019,
               0x0062, 0x0063, 0x0064, 0x0065],
    "ANON": [0x0018, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7,
             0xC016, 0xC017, 0xC018, 0xC019],
    "RC4": [0x0004, 0x0005, 0x0018, 0x0020, 0x0024, 0x008A, 0x008E, 0x0092,
            0xC002, 0xC007, 0xC00C, 0xC011, 0xC016],
    "DES": [0x0009, 0x000C, 0x000F, 0x0012, 0x0015, 0x001A, 0x001E, 0x0022],
    "3DES": [0x000A, 0x000D, 0x0010, 0x0013, 0x0016, 0x001B, 0x001F, 0x0023,
             0x008B, 0x008F, 0x0093, 0xC003, 0xC008, 0xC00D, 0xC012, 0xC017],
    # Static RSA key transport: no forward secrecy. If the certificate key is
    # ever broken (Shor or classical), every recorded session is decryptable.
    "RSA_KEX": [0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D, 0x0041, 0x0084,
                0xC09C, 0xC09D, 0xC0A0, 0xC0A1],
}

# A broad, modern + legacy list used to detect protocol support (<= 1.2)
LEGACY_PROBE_SUITES = [
    0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0xC009, 0xC00A, 0xC013, 0xC014,
    0xC023, 0xC024, 0xC027, 0xC028, 0x009E, 0x009F, 0x0033, 0x0039, 0x0067, 0x006B,
    0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D, 0x000A, 0xC012, 0x0005, 0x0004,
]

VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 389: "ldap", 5432: "postgres"}


class ProbeError(Exception):
    pass


# --------------------------------------------------------------------------
# Socket + STARTTLS
# --------------------------------------------------------------------------

def _recv_line(sock: socket.socket, buf: bytearray) -> bytes:
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProbeError("connection closed during STARTTLS")
        buf.extend(chunk)
        if len(buf) > 65536:
            raise ProbeError("STARTTLS response too long")
    idx = buf.index(b"\n")
    line = bytes(buf[: idx + 1])
    del buf[: idx + 1]
    return line


def _smtp_reply(sock, buf) -> Tuple[int, List[bytes]]:
    lines = []
    while True:
        line = _recv_line(sock, buf)
        lines.append(line)
        if len(line) >= 4 and line[3:4] == b" ":
            return int(line[:3]), lines
        if len(line) < 4:
            return 0, lines


def starttls(sock: socket.socket, proto: str) -> None:
    """Run the plaintext STARTTLS preamble so the socket is ready for a ClientHello."""
    buf = bytearray()
    if proto == "smtp":
        code, _ = _smtp_reply(sock, buf)
        if code != 220:
            raise ProbeError(f"SMTP banner {code}")
        sock.sendall(b"EHLO sslq.invalid\r\n")
        code, lines = _smtp_reply(sock, buf)
        if code != 250:
            raise ProbeError(f"SMTP EHLO {code}")
        if not any(b"STARTTLS" in l.upper() for l in lines):
            raise ProbeError("SMTP server does not advertise STARTTLS")
        sock.sendall(b"STARTTLS\r\n")
        code, _ = _smtp_reply(sock, buf)
        if code != 220:
            raise ProbeError(f"SMTP STARTTLS {code}")
    elif proto == "imap":
        line = _recv_line(sock, buf)
        if not line.startswith(b"* OK") and not line.startswith(b"* PREAUTH"):
            raise ProbeError("IMAP banner")
        sock.sendall(b"a1 STARTTLS\r\n")
        while True:
            line = _recv_line(sock, buf)
            if line.startswith(b"a1 "):
                if not line.startswith(b"a1 OK"):
                    raise ProbeError("IMAP STARTTLS refused")
                break
    elif proto == "pop3":
        if not _recv_line(sock, buf).startswith(b"+OK"):
            raise ProbeError("POP3 banner")
        sock.sendall(b"STLS\r\n")
        if not _recv_line(sock, buf).startswith(b"+OK"):
            raise ProbeError("POP3 STLS refused")
    elif proto == "ftp":
        code, _ = _smtp_reply(sock, buf)
        if code != 220:
            raise ProbeError(f"FTP banner {code}")
        sock.sendall(b"AUTH TLS\r\n")
        code, _ = _smtp_reply(sock, buf)
        if code != 234:
            raise ProbeError(f"FTP AUTH TLS {code}")
    elif proto == "ldap":
        oid = b"1.3.6.1.4.1.1466.20037"
        ext = b"\x80" + bytes([len(oid)]) + oid
        op = b"\x77" + bytes([len(ext)]) + ext
        msg = b"\x02\x01\x01" + op
        sock.sendall(b"\x30" + bytes([len(msg)]) + msg)
        resp = sock.recv(4096)
        if b"\x0a\x01\x00" not in resp:
            raise ProbeError("LDAP StartTLS refused")
    elif proto == "postgres":
        sock.sendall(struct.pack("!II", 8, 80877103))
        if sock.recv(1) != b"S":
            raise ProbeError("PostgreSQL does not accept SSL")
    else:
        raise ProbeError(f"unsupported STARTTLS protocol {proto}")


def open_conn(host: str, port: int, timeout: float, proto: Optional[str]) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    if proto:
        try:
            starttls(sock, proto)
        except Exception:
            sock.close()
            raise
    return sock


# --------------------------------------------------------------------------
# ClientHello builder / ServerHello parser
# --------------------------------------------------------------------------

def _u16(v: int) -> bytes:
    return struct.pack("!H", v)


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _ext(t: int, body: bytes) -> bytes:
    return _u16(t) + _vec16(body)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_client_hello(host: str, version: int, suites: List[int], groups: List[int],
                       tls13: bool) -> bytes:
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna")
        exts += _ext(0x0000, _vec16(b"\x00" + _vec16(name)))
    exts += _ext(0x000A, _vec16(b"".join(_u16(g) for g in groups)))
    exts += _ext(0x000B, b"\x01\x00")                                   # ec_point_formats
    exts += _ext(0x000D, _vec16(b"".join(_u16(s) for s in SIG_ALGS)))
    exts += _ext(0xFF01, b"\x00")                                       # renegotiation_info
    if tls13:
        exts += _ext(0x002B, b"\x02" + _u16(0x0304))                    # supported_versions
        exts += _ext(0x002D, b"\x01\x01")                               # psk_dhe_ke
        exts += _ext(0x0033, _vec16(b""))                               # EMPTY key_share
    body = _u16(0x0303 if tls13 else version)
    body += os.urandom(32)
    body += b"\x20" + os.urandom(32)                                    # legacy session id
    body += _vec16(b"".join(_u16(s) for s in suites))
    body += b"\x01\x00"
    body += _vec16(exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    rec_ver = 0x0301 if version >= 0x0301 else 0x0300
    return b"\x16" + _u16(rec_ver) + _vec16(hs)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProbeError("closed")
        data += chunk
    return data


def read_server_hello(sock: socket.socket) -> Dict:
    """Return {'alert': desc} or a parsed ServerHello dict."""
    hs_buf = b""
    for _ in range(32):
        try:
            hdr = _read_exact(sock, 5)
        except (ProbeError, socket.timeout, ConnectionResetError, OSError):
            return {"closed": True}
        ctype, _ver, length = hdr[0], struct.unpack("!H", hdr[1:3])[0], struct.unpack("!H", hdr[3:5])[0]
        try:
            payload = _read_exact(sock, length)
        except (ProbeError, socket.timeout, ConnectionResetError, OSError):
            return {"closed": True}
        if ctype == 0x15:
            return {"alert": payload[1] if len(payload) > 1 else -1}
        if ctype != 0x16:
            return {"closed": True, "unexpected": ctype}
        hs_buf += payload
        if len(hs_buf) < 4:
            continue
        if hs_buf[0] != 0x02:
            return {"closed": True, "unexpected_hs": hs_buf[0]}
        hlen = struct.unpack("!I", b"\x00" + hs_buf[1:4])[0]
        if len(hs_buf) < 4 + hlen:
            continue
        return _parse_server_hello(hs_buf[4:4 + hlen])
    return {"closed": True}


def _parse_server_hello(b: bytes) -> Dict:
    p = 0
    version = struct.unpack("!H", b[p:p + 2])[0]; p += 2
    rnd = b[p:p + 32]; p += 32
    sid_len = b[p]; p += 1 + sid_len
    suite = struct.unpack("!H", b[p:p + 2])[0]; p += 2
    p += 1  # compression
    res = {"version": version, "suite": suite, "hrr": rnd == HRR_RANDOM, "group": None}
    if p + 2 <= len(b):
        ext_len = struct.unpack("!H", b[p:p + 2])[0]; p += 2
        end = p + ext_len
        while p + 4 <= end:
            et, el = struct.unpack("!HH", b[p:p + 4]); p += 4
            ed = b[p:p + el]; p += el
            if et == 0x002B and len(ed) >= 2:
                res["version"] = struct.unpack("!H", ed[:2])[0]
            elif et == 0x0033 and len(ed) >= 2:
                res["group"] = struct.unpack("!H", ed[:2])[0]
    return res


def hello(host, port, timeout, proto, sni, version, suites, groups, tls13) -> Dict:
    try:
        sock = open_conn(host, port, timeout, proto)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    try:
        sock.sendall(build_client_hello(sni, version, suites, groups, tls13))
        return read_server_hello(sock)
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# High-level probes
# --------------------------------------------------------------------------

def probe_tls13_groups(host, port, timeout, proto, sni) -> Dict:
    """Enumerate supported TLS 1.3 groups and the server-preferred one."""
    supported = []
    tls13 = None
    for g in GROUPS:
        r = hello(host, port, timeout, proto, sni, 0x0304, TLS13_SUITES, [g], True)
        if "error" in r:
            raise ProbeError(r["error"])
        if r.get("version") == 0x0304:
            tls13 = True
            sel = r.get("group")
            if sel == g:
                supported.append(g)
        elif r.get("version") is not None and tls13 is None:
            tls13 = False
    preferred = None
    if supported:
        r = hello(host, port, timeout, proto, sni, 0x0304, TLS13_SUITES, list(GROUPS), True)
        preferred = r.get("group")
        # Preference between PQC and classical when a real client sends both
        classical = [g for g in supported if g in CLASSICAL_GROUPS]
        pqc = [g for g in supported if g in PQC_GROUPS]
        pref_mixed = None
        if classical and pqc:
            r2 = hello(host, port, timeout, proto, sni, 0x0304, TLS13_SUITES,
                       [0x11EC, 0x001D, 0x0017] + pqc + classical, True)
            pref_mixed = r2.get("group")
    else:
        pref_mixed = None
    return {
        "tls13": bool(tls13) or bool(supported),
        "supported_groups": [GROUPS[g] for g in supported],
        "supported_group_ids": supported,
        "preferred_group": GROUPS.get(preferred) if preferred else None,
        "preferred_when_mixed": GROUPS.get(pref_mixed) if pref_mixed else None,
    }


def probe_versions(host, port, timeout, proto, sni) -> List[str]:
    out = []
    for v in (0x0300, 0x0301, 0x0302, 0x0303):
        groups = [0x001D, 0x0017, 0x0018, 0x0019]
        suites = LEGACY_PROBE_SUITES + sum(CIPHER_CATEGORIES.values(), [])
        r = hello(host, port, timeout, proto, sni, v, suites, groups, False)
        if r.get("version") == v and not r.get("hrr"):
            out.append(VERSIONS[v])
    return out


def probe_cipher_categories(host, port, timeout, proto, sni, versions: List[str]) -> Dict[str, Optional[str]]:
    """For each weak category, return the accepted suite (hex) or None."""
    legacy = [v for v, n in VERSIONS.items() if n in versions and v <= 0x0303]
    if not legacy:
        return {k: None for k in CIPHER_CATEGORIES}
    top = max(legacy)
    res = {}
    for cat, suites in CIPHER_CATEGORIES.items():
        r = hello(host, port, timeout, proto, sni, top, suites, [0x001D, 0x0017, 0x0018], False)
        if r.get("suite") in suites and not r.get("hrr"):
            res[cat] = f"0x{r['suite']:04X}"
        else:
            res[cat] = None
    return res


def fetch_chain(host, port, timeout, proto, sni) -> Tuple[List[bytes], Optional[str], Optional[str]]:
    """Return (DER chain leaf-first, negotiated protocol, error)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    try:
        sock = open_conn(host, port, timeout, proto)
    except Exception as e:  # noqa: BLE001
        return [], None, str(e)
    try:
        server_hostname = sni if sni and not _is_ip(sni) else None
        with ctx.wrap_socket(sock, server_hostname=server_hostname) as s:
            chain = []
            if hasattr(s, "get_unverified_chain"):
                try:
                    chain = [bytes(c) if isinstance(c, (bytes, bytearray)) else c.public_bytes(ssl.ENCODING_DER)
                             for c in (s.get_unverified_chain() or [])]
                except Exception:  # noqa: BLE001
                    chain = []
            if not chain:
                leaf = s.getpeercert(binary_form=True)
                chain = _openssl_showcerts(host, port, timeout, proto, sni) or ([leaf] if leaf else [])
            return chain, s.version(), None
    except Exception as e:  # noqa: BLE001
        return [], None, f"{type(e).__name__}: {e}"


def _openssl_showcerts(host, port, timeout, proto, sni) -> List[bytes]:
    """Fallback for Python < 3.13: full chain via `openssl s_client -showcerts`."""
    if not shutil.which("openssl"):
        return []
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-showcerts"]
    if sni and not _is_ip(sni):
        cmd += ["-servername", sni]
    if proto in ("smtp", "imap", "pop3", "ftp", "ldap", "postgres"):
        cmd += ["-starttls", proto]
    try:
        out = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout).stdout
    except Exception:  # noqa: BLE001
        return []
    ders = []
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", out, re.S):
        try:
            ders.append(ssl.PEM_cert_to_DER_cert(pem))
        except Exception:  # noqa: BLE001
            pass
    return ders


def scan_tls(host: str, port: int, timeout: float = 8.0, proto: Optional[str] = None,
             sni: Optional[str] = None) -> Dict:
    sni = sni or host
    result = {"host": host, "port": port, "starttls": proto, "error": None}
    try:
        g = probe_tls13_groups(host, port, timeout, proto, sni)
    except ProbeError as e:
        result["error"] = str(e)
        return result
    result.update(g)
    versions = probe_versions(host, port, timeout, proto, sni)
    if result["tls13"]:
        versions.append("TLSv1.3")
    result["versions"] = versions
    result["weak_ciphers"] = probe_cipher_categories(host, port, timeout, proto, sni, versions)
    chain, negotiated, err = fetch_chain(host, port, timeout, proto, sni)
    result["chain_der"] = chain
    result["negotiated_version"] = negotiated
    if err and not chain:
        result["chain_error"] = err
    if not versions and not chain:
        result["error"] = "no TLS handshake possible (not a TLS service?)"
    return result
