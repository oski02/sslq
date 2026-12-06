"""SSH algorithm inventory from the server's cleartext SSH_MSG_KEXINIT (RFC 4253 7.1)."""

import os
import socket
import struct
from typing import Dict, List

PQC_KEX = {
    "mlkem768x25519-sha256",          # OpenSSH 9.9+, default from 10.0
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
MLKEM1024_KEX = {"mlkem1024nistp384-sha384"}
WEAK_KEX = {
    "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-", "gss-gex-sha1-",
}
WEAK_HOSTKEY = {"ssh-dss": "critical", "ssh-rsa": "high"}  # ssh-rsa = RSA/SHA-1 signatures
WEAK_CIPHER_MARKERS = ("cbc", "arcfour", "3des", "blowfish", "cast128", "none")
WEAK_MAC_MARKERS = ("md5", "-96", "ripemd", "umac-64")
SHA1_MAC = ("hmac-sha1",)


def _namelist(b: bytes, p: int):
    n = struct.unpack("!I", b[p:p + 4])[0]
    v = b[p + 4:p + 4 + n].decode(errors="replace")
    return (v.split(",") if v else []), p + 4 + n


def scan_ssh(host: str, port: int = 22, timeout: float = 8.0) -> Dict:
    res = {"host": host, "port": port, "error": None}
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
    except Exception as e:  # noqa: BLE001
        res["error"] = str(e)
        return res
    try:
        buf = b""
        while b"\n" not in buf:
            c = sock.recv(1024)
            if not c:
                raise ConnectionError("closed before banner")
            buf += c
            if len(buf) > 8192:
                raise ConnectionError("no SSH banner")
            # RFC 4253 allows other lines before the banner
            while b"\n" in buf and not buf.startswith(b"SSH-"):
                buf = buf.split(b"\n", 1)[1]
        banner, rest = buf.split(b"\n", 1)
        res["banner"] = banner.strip().decode(errors="replace")
        if not res["banner"].startswith("SSH-"):
            raise ConnectionError("not an SSH service")
        sock.sendall(b"SSH-2.0-sslq_inventory\r\n")
        buf = rest
        while len(buf) < 5:
            c = sock.recv(4096)
            if not c:
                raise ConnectionError("closed before KEXINIT")
            buf += c
        plen = struct.unpack("!I", buf[:4])[0]
        if plen > 65536:
            raise ConnectionError("KEXINIT too large")
        while len(buf) < 4 + plen:
            c = sock.recv(8192)
            if not c:
                raise ConnectionError("truncated KEXINIT")
            buf += c
        pad = buf[4]
        payload = buf[5:4 + plen - pad]
        if payload[0] != 20:
            raise ConnectionError(f"unexpected SSH message {payload[0]}")
        p = 17
        fields = ["kex", "hostkey", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c",
                  "comp_c2s", "comp_s2c"]
        for f in fields:
            res[f], p = _namelist(payload, p)
        res["kex"] = [k for k in res["kex"] if not k.startswith(("ext-info", "kex-strict"))]
        res["ciphers"] = sorted(set(res.pop("ciphers_c2s")) | set(res.pop("ciphers_s2c")))
        res["macs"] = sorted(set(res.pop("macs_c2s")) | set(res.pop("macs_s2c")))
        for k in ("comp_c2s", "comp_s2c"):
            res.pop(k)
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return res


def analyze_ssh_algs(kex: List[str], hostkey: List[str], ciphers: List[str], macs: List[str]) -> Dict:
    return {
        "pqc_kex": [k for k in kex if k in PQC_KEX],
        "mlkem1024_kex": [k for k in kex if k in MLKEM1024_KEX],
        "weak_kex": [k for k in kex if k in WEAK_KEX or k.startswith(("gss-group1", "gss-gex-sha1"))],
        "weak_hostkey": [h for h in hostkey if h in WEAK_HOSTKEY],
        "weak_ciphers": [c for c in ciphers if any(m in c for m in WEAK_CIPHER_MARKERS)],
        "weak_macs": [m for m in macs if any(x in m for x in WEAK_MAC_MARKERS)],
        "sha1_macs": [m for m in macs if m.startswith(SHA1_MAC) and not any(x in m for x in WEAK_MAC_MARKERS)],
    }
