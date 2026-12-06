"""X.509 / key metadata extraction. Never stores private key material."""

import base64
import datetime
import hashlib
import struct
from typing import Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# Public-key algorithm OIDs -> family
PK_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
# SLH-DSA (FIPS 205): 2.16.840.1.101.3.4.3.20 .. .31
for i, n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                       "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    PK_OIDS[f"2.16.840.1.101.3.4.3.{20 + i}"] = f"SLH-DSA-{n}"

PQC_FAMILIES = ("ML-DSA", "SLH-DSA", "ML-KEM", "LMS", "XMSS")

CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
          "prime256v1": "P-256", "brainpoolP256r1": "brainpoolP256r1"}


def _utc(dt: datetime.datetime) -> str:
    return dt.replace(microsecond=0).isoformat()


def key_info_from_public(pub) -> Dict:
    if isinstance(pub, rsa.RSAPublicKey):
        return {"key_type": "RSA", "key_size": pub.key_size}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"key_type": "EC", "key_size": pub.curve.key_size,
                "curve": CURVES.get(pub.curve.name, pub.curve.name)}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"key_type": "DSA", "key_size": pub.key_size}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"key_type": "Ed25519", "key_size": 256}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"key_type": "Ed448", "key_size": 448}
    name = type(pub).__name__
    for fam in ("MLDSA", "MLKEM", "SLHDSA"):
        if fam in name.upper():
            return {"key_type": name.replace("PublicKey", ""), "key_size": None}
    return {"key_type": name, "key_size": None}


def _sig_info(cert: x509.Certificate) -> Dict:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", oid.dotted_string)
    h = None
    try:
        if cert.signature_hash_algorithm is not None:
            h = cert.signature_hash_algorithm.name.upper()
    except Exception:  # noqa: BLE001
        h = None
    if h is None:
        lname = name.lower()
        for cand in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
            if cand in lname.replace("-", ""):
                h = cand.upper()
    return {"sig_alg": name, "sig_oid": oid.dotted_string, "sig_hash": h}


def cert_info(cert: x509.Certificate) -> Dict:
    info = {}
    try:
        spki_oid = cert.public_key_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        spki_oid = None
    try:
        info.update(key_info_from_public(cert.public_key()))
    except Exception:  # noqa: BLE001 - e.g. a PQC key the backend cannot load
        info.update({"key_type": PK_OIDS.get(spki_oid, spki_oid or "unknown"), "key_size": None})
    if spki_oid in PK_OIDS and any(PK_OIDS[spki_oid].startswith(p) for p in PQC_FAMILIES):
        info["key_type"] = PK_OIDS[spki_oid]
    info["key_oid"] = spki_oid
    info.update(_sig_info(cert))

    def cn(n):
        try:
            a = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            return a[0].value if a else n.rfc4514_string()
        except Exception:  # noqa: BLE001
            return str(n)

    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        is_ca = False
    except Exception:  # noqa: BLE001
        is_ca = False
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = san.get_values_for_type(x509.DNSName)[:20]
    except Exception:  # noqa: BLE001
        sans = []
    der = cert.public_bytes(serialization.Encoding.DER)
    try:
        ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex()
    except Exception:  # noqa: BLE001
        ski = None
    try:
        aki_v = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
        aki = aki_v.hex() if aki_v else None
    except Exception:  # noqa: BLE001
        aki = None
    info.update({
        "ski": ski,
        "aki": aki,
        "subject": cn(cert.subject),
        "subject_dn": cert.subject.rfc4514_string(),
        "issuer": cn(cert.issuer),
        "issuer_dn": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": _utc(nb),
        "not_after": _utc(na),
        "validity_days": (na - nb).days,
        "days_left": (na - datetime.datetime.now(datetime.timezone.utc)).days,
        "is_ca": is_ca,
        "self_signed": cert.subject == cert.issuer,
        "san": sans,
        "sha256": hashlib.sha256(der).hexdigest(),
    })
    return info


def load_der_cert(der: bytes) -> Optional[Dict]:
    try:
        return cert_info(x509.load_der_x509_certificate(der))
    except Exception:  # noqa: BLE001
        return None


# ----------------------------- SSH keys ------------------------------------

def ssh_pubkey_info(line: str) -> Optional[Dict]:
    """Parse 'type base64 [comment]' possibly prefixed by authorized_keys options."""
    toks = line.strip().split()
    for i, t in enumerate(toks):
        if t.startswith(("ssh-", "ecdsa-", "sk-", "rsa-sha2")) and i + 1 < len(toks):
            ktype, blob = t, toks[i + 1]
            try:
                raw = base64.b64decode(blob)
            except Exception:  # noqa: BLE001
                continue
            info = {"key_type": ktype, "key_size": None,
                    "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")}
            try:
                pub = serialization.load_ssh_public_key(f"{ktype} {blob}".encode())
                ki = key_info_from_public(pub)
                info["key_size"] = ki.get("key_size")
                info["family"] = ki["key_type"]
                if "curve" in ki:
                    info["curve"] = ki["curve"]
            except Exception:  # noqa: BLE001
                info["family"] = "DSA" if ktype == "ssh-dss" else ktype
                if ktype == "ssh-dss":
                    info["key_size"] = _ssh_dss_size(raw)
            return info
    return None


def _ssh_dss_size(raw: bytes) -> Optional[int]:
    try:
        p = 0
        ln = struct.unpack("!I", raw[p:p + 4])[0]; p += 4 + ln
        ln = struct.unpack("!I", raw[p:p + 4])[0]
        return (ln - (1 if raw[p + 4] == 0 else 0)) * 8
    except Exception:  # noqa: BLE001
        return None


def openssh_private_pub(data: bytes) -> Optional[Dict]:
    """Public half of an openssh-key-v1 private key, readable even when encrypted."""
    try:
        b64 = b"".join(l for l in data.splitlines() if l and not l.startswith(b"-----"))
        raw = base64.b64decode(b64)
        magic = b"openssh-key-v1\x00"
        if not raw.startswith(magic):
            return None
        p = len(magic)

        def s():
            nonlocal p
            n = struct.unpack("!I", raw[p:p + 4])[0]; p += 4
            v = raw[p:p + n]; p += n
            return v
        cipher = s(); s(); s()
        p += 4  # nkeys
        pub = s()
        ktype = pub[4:4 + struct.unpack("!I", pub[:4])[0]].decode()
        info = ssh_pubkey_info(f"{ktype} {base64.b64encode(pub).decode()}") or {}
        info["encrypted"] = cipher != b"none"
        return info
    except Exception:  # noqa: BLE001
        return None
