"""
Public-trust detection: does a certificate chain anchor to a CA in a public
(browser / OS) trust store? Used to tell public PKI from private/internal PKI,
because some rules (Chrome distrust of P-256 CAs, 100-day validity) only apply
to publicly trusted certificates.
"""

import ipaddress
import os
import socket
import ssl
import threading
from typing import Dict, List, Optional

from cryptography import x509

CANDIDATES = [
    "/etc/ssl/certs/ca-certificates.crt",        # Debian/Ubuntu/Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",          # RHEL/Fedora
    "/etc/ssl/ca-bundle.pem",                    # SUSE
    "/etc/ssl/cert.pem",                         # macOS / BSD
    "/usr/local/etc/openssl/cert.pem",
]

_lock = threading.Lock()
_store: Optional[Dict] = None
_bundle_override: Optional[str] = None


def set_bundle(path: Optional[str]) -> None:
    global _bundle_override, _store
    _bundle_override = path
    _store = None


def _load_ders() -> (List[bytes], str):
    paths = [_bundle_override] if _bundle_override else []
    if not _bundle_override:
        try:
            import certifi  # Mozilla root program
            paths.append(certifi.where())
        except ImportError:
            pass
        paths += CANDIDATES
    for p in paths:
        if p and os.path.isfile(p):
            try:
                with open(p, "rb") as fh:
                    certs = x509.load_pem_x509_certificates(fh.read())
                if certs:
                    from cryptography.hazmat.primitives.serialization import Encoding
                    return [c.public_bytes(Encoding.DER) for c in certs], p
            except Exception:  # noqa: BLE001
                continue
    # Windows / generic: whatever the OS default context exposes
    try:
        ctx = ssl.create_default_context()
        ders = ctx.get_ca_certs(binary_form=True)
        if ders:
            return ders, "system-default-context"
    except Exception:  # noqa: BLE001
        pass
    return [], ""


def store() -> Dict:
    global _store
    with _lock:
        if _store is None:
            from .certinfo import load_der_cert
            ders, src = _load_ders()
            fps, subjects = set(), {}
            for d in ders:
                ci = load_der_cert(d)
                if not ci:
                    continue
                fps.add(ci["sha256"])
                subjects.setdefault(ci["subject_dn"], set()).add(ci.get("ski"))
            _store = {"fingerprints": fps, "subjects": subjects, "source": src, "count": len(fps)}
        return _store


def is_public_chain(chain: List[Dict]) -> Optional[bool]:
    """True if any certificate is, or is issued by, a trusted root. None if no trust store."""
    st = store()
    if not st["count"]:
        return None
    for c in chain:
        if c.get("sha256") in st["fingerprints"]:
            return True
        skis = st["subjects"].get(c.get("issuer_dn"))
        if skis is not None and (not c.get("aki") or c.get("aki") in skis or skis == {None}):
            return True
    return False


def exposure_of(host: str) -> str:
    """'internal' if the host resolves only to private / loopback / link-local addresses."""
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except Exception:  # noqa: BLE001
        return "unknown"
    kinds = set()
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            continue
        internal = ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
        if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
            internal = True  # CGNAT
        kinds.add("internal" if internal else "external")
    if not kinds:
        return "unknown"
    return "external" if "external" in kinds else "internal"
