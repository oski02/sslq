"""
Host-side inventory: certificates and keys on disk, sshd configuration,
UEFI Secure Boot key databases (PK/KEK/db) and certificates embedded in
firmware images. Only metadata is recorded - never private key material.
"""

import glob
import os
import re
import struct
import uuid
from typing import Dict, Iterator, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .certinfo import cert_info, key_info_from_public, openssh_private_pub, ssh_pubkey_info
from .sshprobe import analyze_ssh_algs

DEFAULT_PATHS = ["/etc/ssl", "/etc/pki", "/etc/ssh", "/etc/nginx", "/etc/apache2", "/etc/httpd",
                 "/etc/haproxy", "/etc/postfix", "/etc/dovecot", "/etc/openvpn", "/etc/ipsec.d",
                 "/etc/swanctl", "/etc/strongswan", "/etc/wireguard", "/usr/local/etc", "/opt",
                 "/root/.ssh", "/home"]
# System trust stores: hundreds of public roots, excluded unless requested
TRUST_STORE_HINTS = ("/etc/ssl/certs", "/etc/pki/ca-trust/extracted", "/etc/pki/tls/certs/ca-bundle",
                     "/usr/share/ca-certificates", "/etc/ca-certificates", "/etc/pki/ca-trust/source")
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "site-packages", "dist-packages", "proc", "sys",
             "test", "tests", "testdata", "test_data", "fixtures", "testing"}
BUNDLE_MIN = 20  # a PEM file with this many CA certificates is treated as a trust bundle
CERT_EXT = (".pem", ".crt", ".cer", ".der", ".key", ".pub", ".ca-bundle", ".chain")
SSH_NAMES = ("authorized_keys", "authorized_keys2", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
MAX_FILE = 5 * 1024 * 1024

PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.+?)-----END \1-----", re.S)

EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EFI_CERT_X509 = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
EFI_CERT_SHA256 = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")


def _walk(paths: List[str], include_trust: bool) -> Iterator[str]:
    seen = set()
    for root in paths:
        if os.path.isfile(root):
            yield root
            continue
        for d, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            if not include_trust and d.startswith(TRUST_STORE_HINTS):
                dirs[:] = []
                continue
            for f in files:
                p = os.path.join(d, f)
                if p in seen:
                    continue
                seen.add(p)
                low = f.lower()
                if low.endswith(CERT_EXT) or low in SSH_NAMES or low.startswith(("ssh_host_", "sshd_config")) \
                        or d.endswith(("/ssh", "/.ssh", "sshd_config.d")):
                    yield p


def _read(path: str, limit: int = MAX_FILE) -> Optional[bytes]:
    try:
        if os.path.islink(path) or os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def scan_file(path: str, include_trust: bool = False) -> List[Dict]:
    data = _read(path)
    if not data:
        return []
    out = []
    base = os.path.basename(path)
    if base.startswith("sshd_config") or path.rstrip("/").endswith("sshd_config.d") or "/sshd_config.d/" in path:
        cfg = parse_sshd_config(data.decode(errors="replace"))
        if cfg:
            out.append({"kind": "ssh-config", "location": path, "details": cfg})
        return out
    found_pem = False
    for m in PEM_RE.finditer(data):
        found_pem = True
        label = m.group(1).decode()
        block = m.group(0)
        if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
            try:
                c = x509.load_pem_x509_certificate(block.replace(b"TRUSTED ", b""))
                out.append({"kind": "certificate", "location": path, "details": cert_info(c)})
            except Exception:  # noqa: BLE001
                pass
        elif label == "OPENSSH PRIVATE KEY":
            ki = openssh_private_pub(block)
            if ki:
                out.append({"kind": "ssh-key", "location": path, "details": dict(ki, private=True)})
        elif "PRIVATE KEY" in label:
            ki = _private_key_meta(label, block)
            out.append({"kind": "private-key", "location": path, "details": ki})
        elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
            try:
                pub = serialization.load_pem_public_key(block)
                out.append({"kind": "public-key", "location": path, "details": key_info_from_public(pub)})
            except Exception:  # noqa: BLE001
                pass
    if found_pem:
        cas = [a for a in out if a["kind"] == "certificate" and a["details"].get("is_ca")]
        if not include_trust and len(cas) >= BUNDLE_MIN:
            rest = [a for a in out if not (a["kind"] == "certificate" and a["details"].get("is_ca"))]
            rest.append({"kind": "trust-bundle", "location": path,
                         "details": {"ca_count": len(cas), "note": "embedded CA bundle; use --include-trust-store"}})
            return rest
        return out
    # DER certificate
    if data[:2] == b"\x30\x82" and path.lower().endswith((".der", ".cer", ".crt")):
        try:
            c = x509.load_der_x509_certificate(data)
            out.append({"kind": "certificate", "location": path, "details": cert_info(c)})
            return out
        except Exception:  # noqa: BLE001
            pass
    # SSH public keys / authorized_keys
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return out
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ki = ssh_pubkey_info(line)
        if ki:
            out.append({"kind": "ssh-key", "location": f"{path}:{n}",
                        "details": dict(ki, authorized=base.startswith("authorized_keys"))})
    return out


def _private_key_meta(label: str, block: bytes) -> Dict:
    if "ENCRYPTED" in label:
        return {"key_type": "unknown (encrypted PKCS#8)", "key_size": None, "encrypted": True}
    try:
        k = serialization.load_pem_private_key(block, password=None)
        info = key_info_from_public(k.public_key())
        del k
        return dict(info, encrypted=False)
    except TypeError:
        return {"key_type": label.replace(" PRIVATE KEY", "") or "unknown", "key_size": None, "encrypted": True}
    except Exception:  # noqa: BLE001
        return {"key_type": label.replace(" PRIVATE KEY", "") or "unknown", "key_size": None}


def parse_sshd_config(text: str) -> Dict:
    cfg = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower().startswith("match "):
            break
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        k, v = parts[0].lower(), parts[1].strip()
        if k in ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs", "pubkeyacceptedalgorithms",
                 "pubkeyacceptedkeytypes") and k not in cfg:
            cfg[k] = v
        elif k == "hostkey":
            cfg.setdefault("hostkey_files", []).append(v)
    if not cfg:
        return {}
    explicit = {}
    for key, field in (("kexalgorithms", "kex"), ("hostkeyalgorithms", "hostkey"),
                       ("ciphers", "ciphers"), ("macs", "macs")):
        if key in cfg:
            val = cfg[key]
            explicit[field] = None if val[:1] in "+-^" else [x.strip() for x in val.split(",")]
            if val[:1] == "+":
                explicit[field + "_added"] = [x.strip() for x in val[1:].split(",")]
    cfg["explicit"] = explicit
    a = analyze_ssh_algs(
        (explicit.get("kex") or []) + explicit.get("kex_added", []),
        (explicit.get("hostkey") or []) + explicit.get("hostkey_added", []),
        (explicit.get("ciphers") or []) + explicit.get("ciphers_added", []),
        (explicit.get("macs") or []) + explicit.get("macs_added", []),
    )
    cfg["analysis"] = a
    return cfg


def scan_host(paths: Optional[List[str]] = None, include_trust: bool = False) -> List[Dict]:
    assets = []
    for p in _walk(paths or [p for p in DEFAULT_PATHS if os.path.exists(p)], include_trust):
        assets.extend(scan_file(p, include_trust))
    return assets


# --------------------------- UEFI Secure Boot -------------------------------

def parse_signature_list(data: bytes) -> List[Dict]:
    """Parse an EFI_SIGNATURE_LIST sequence (as in .esl files / efivars minus 4-byte attrs)."""
    out = []
    p = 0
    while p + 28 <= len(data):
        stype = uuid.UUID(bytes_le=data[p:p + 16])
        lsize, hsize, ssize = struct.unpack("<III", data[p + 16:p + 28])
        if lsize < 28 or p + lsize > len(data) or ssize < 16:
            break
        q = p + 28 + hsize
        while q + ssize <= p + lsize:
            owner = str(uuid.UUID(bytes_le=data[q:q + 16]))
            body = data[q + 16:q + ssize]
            if stype == EFI_CERT_X509:
                try:
                    out.append({"type": "x509", "owner": owner,
                                "cert": cert_info(x509.load_der_x509_certificate(body))})
                except Exception:  # noqa: BLE001
                    out.append({"type": "x509-unparsed", "owner": owner})
            elif stype == EFI_CERT_SHA256:
                out.append({"type": "sha256", "owner": owner})
            else:
                out.append({"type": str(stype), "owner": owner})
            q += ssize
        p += lsize
    return out


def scan_efi(esl_files: Optional[List[str]] = None) -> List[Dict]:
    """Read PK/KEK/db from efivarfs (Linux) or from .esl files exported on Windows."""
    assets = []
    sources = []
    if esl_files:
        for f in esl_files:
            name = os.path.splitext(os.path.basename(f))[0]
            sources.append((name, f, 0))
    else:
        base = "/sys/firmware/efi/efivars"
        for var, guid in (("PK", EFI_GLOBAL), ("KEK", EFI_GLOBAL), ("db", EFI_IMAGE_SECURITY)):
            path = os.path.join(base, f"{var}-{guid}")
            if os.path.exists(path):
                sources.append((var, path, 4))
        sb = os.path.join(base, f"SecureBoot-{EFI_GLOBAL}")
        if os.path.exists(base):
            state = _read(sb, 64)
            assets.append({"kind": "secure-boot-state", "location": sb,
                           "details": {"enabled": bool(state and state[-1] == 1), "readable": state is not None}})
    for var, path, skip in sources:
        data = _read(path, 1024 * 1024)
        if data is None:
            continue
        entries = parse_signature_list(data[skip:])
        hashes = sum(1 for e in entries if e["type"] == "sha256")
        for e in entries:
            if e["type"] == "x509":
                assets.append({"kind": "efi-cert", "location": f"UEFI:{var}",
                               "details": dict(e["cert"], efi_var=var, owner=e["owner"], source=path)})
        if hashes:
            assets.append({"kind": "efi-hashes", "location": f"UEFI:{var}",
                           "details": {"efi_var": var, "count": hashes}})
    return assets


# ----------------------------- Firmware -------------------------------------

def scan_firmware(path: str, max_bytes: int = 512 * 1024 * 1024) -> List[Dict]:
    """Heuristic carving of DER/PEM X.509 certificates embedded in a firmware image."""
    try:
        size = os.path.getsize(path)
        if size > max_bytes:
            return [{"kind": "firmware-error", "location": path, "details": {"error": "image too large"}}]
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        return [{"kind": "firmware-error", "location": path, "details": {"error": str(e)}}]
    seen = set()
    assets = []
    i = data.find(b"\x30\x82")
    while i != -1 and i + 4 < len(data):
        ln = struct.unpack("!H", data[i + 2:i + 4])[0]
        # a certificate starts with SEQUENCE(30 82 LL LL) SEQUENCE(30 82 ...) for tbsCertificate
        if 200 <= ln <= 16384 and data[i + 4:i + 6] in (b"\x30\x82", b"\x30\x81"):
            try:
                c = x509.load_der_x509_certificate(data[i:i + 4 + ln])
                info = cert_info(c)
                if info["sha256"] not in seen:
                    seen.add(info["sha256"])
                    assets.append({"kind": "firmware-cert", "location": f"{path}@0x{i:x}",
                                   "details": dict(info, offset=i, image=path)})
            except Exception:  # noqa: BLE001
                pass
        i = data.find(b"\x30\x82", i + 1)
    for m in PEM_RE.finditer(data):
        if m.group(1) == b"CERTIFICATE":
            try:
                info = cert_info(x509.load_pem_x509_certificate(m.group(0)))
                if info["sha256"] not in seen:
                    seen.add(info["sha256"])
                    assets.append({"kind": "firmware-cert", "location": f"{path}@0x{m.start():x}",
                                   "details": dict(info, offset=m.start(), image=path)})
            except Exception:  # noqa: BLE001
                pass
    if not assets:
        assets.append({"kind": "firmware-image", "location": path,
                       "details": {"certificates_found": 0, "size": size}})
    return assets
