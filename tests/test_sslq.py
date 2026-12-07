import os
import struct
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sslqlib import tlsprobe  # noqa: E402
from sslqlib.hostscan import parse_signature_list, parse_sshd_config  # noqa: E402
from sslqlib.inventory import diff_baseline, finalize, meta, parse_nmap_xml, parse_target, summarize  # noqa: E402
from sslqlib.report import console, html_report, markdown  # noqa: E402
from sslqlib.rules import evaluate  # noqa: E402
from sslqlib.sshprobe import analyze_ssh_algs  # noqa: E402


def rules_of(asset, profile="nist"):
    return {f["rule"]: f["severity"] for f in evaluate(asset, profile)}


# ----------------------------------------------------------------- targets

def test_parse_target_variants():
    assert parse_target("example.com") == {"host": "example.com", "port": 443, "service": "tls",
                                           "starttls": None, "sni": "example.com"}
    assert parse_target("mail.example.com:587")["starttls"] == "smtp"
    assert parse_target("imap://h")["port"] == 143
    assert parse_target("ssh://h:2222") == {"host": "h", "port": 2222, "service": "ssh"}
    assert parse_target("h:22")["service"] == "ssh"
    assert parse_target("ldaps://h")["starttls"] is None


def test_nmap_import(tmp_path):
    xml = """<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="srv.local"/></hostnames><ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
    <port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>
    <port protocol="tcp" portid="25"><state state="open"/><service name="smtp"/></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports></host></nmaprun>"""
    p = tmp_path / "n.xml"
    p.write_text(xml)
    t = parse_nmap_xml(str(p))
    assert {(x["port"], x["service"], x.get("starttls")) for x in t} == {
        (22, "ssh", None), (8443, "tls", None), (25, "tls", "smtp")}


# ----------------------------------------------------------------- TLS wire

def test_client_hello_has_empty_key_share_and_group():
    ch = tlsprobe.build_client_hello("example.com", 0x0304, tlsprobe.TLS13_SUITES, [0x11EC], True)
    assert ch[0] == 0x16
    assert b"\x00\x33\x00\x02\x00\x00" in ch          # key_share with empty client_shares
    assert b"\x00\x0a\x00\x04\x00\x02\x11\xec" in ch  # supported_groups = [X25519MLKEM768]
    assert b"example.com" in ch


def test_parse_hello_retry_request():
    exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, 0x11EC)
    body = struct.pack("!H", 0x0303) + tlsprobe.HRR_RANDOM + b"\x00" + struct.pack("!H", 0x1301) + b"\x00" \
        + struct.pack("!H", len(exts)) + exts
    r = tlsprobe._parse_server_hello(body)
    assert r == {"version": 0x0304, "suite": 0x1301, "hrr": True, "group": 0x11EC}


# ----------------------------------------------------------------- host parsers

def test_sshd_config_forced_classical():
    cfg = parse_sshd_config("KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-dss\n")
    a = {"kind": "ssh-config", "location": "/etc/ssh/sshd_config", "details": cfg}
    r = rules_of(a)
    assert r["SSH-KEX-CLASSICAL"] == "high"
    assert r["SSH-KEX-WEAK"] == "critical"
    assert r["SSH-HOSTKEY-WEAK"] == "critical"


def test_sshd_config_defaults_not_flagged():
    cfg = parse_sshd_config("KexAlgorithms +diffie-hellman-group14-sha256\nPort 22\n")
    a = {"kind": "ssh-config", "location": "x", "details": cfg}
    assert "SSH-KEX-CLASSICAL" not in rules_of(a)


def test_efi_signature_list_hashes():
    owner = uuid.uuid4().bytes_le
    sha = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le
    entries = owner + b"\x11" * 32 + owner + b"\x22" * 32
    esl = sha + struct.pack("<III", 28 + len(entries), 0, 48) + entries
    out = parse_signature_list(esl)
    assert [e["type"] for e in out] == ["sha256", "sha256"]


# ----------------------------------------------------------------- rules

def tls(**kw):
    d = {"tls13": True, "versions": ["TLSv1.2", "TLSv1.3"], "supported_groups": ["x25519"],
         "weak_ciphers": {}, "preferred_group": "x25519"}
    d.update(kw)
    return {"kind": "tls-service", "location": "tls://h:443", "details": d}


def test_tls_classical_kex_is_high():
    assert rules_of(tls())["TLS-KEX-CLASSICAL"] == "high"


def test_tls_pqc_ok_but_not_cnsa2():
    a = tls(supported_groups=["x25519", "X25519MLKEM768"], preferred_group="X25519MLKEM768")
    assert rules_of(a)["TLS-KEX-PQC"] == "info"
    assert rules_of(a, "cnsa2")["CNSA2-KEX-LEVEL"] == "high"
    b = tls(supported_groups=["MLKEM1024"], preferred_group="MLKEM1024")
    assert "CNSA2-KEX-LEVEL" not in rules_of(b, "cnsa2")


def test_tls_not_preferred_and_legacy():
    a = tls(supported_groups=["x25519", "X25519MLKEM768"], preferred_when_mixed="x25519",
            versions=["TLSv1.0", "TLSv1.3"], weak_ciphers={"RSA_KEX": "0x002F", "RC4": "0x0005"})
    r = rules_of(a)
    assert r["TLS-KEX-PQC-NOT-PREFERRED"] == "medium"
    assert r["TLS-LEGACY"] == "high" and r["TLS-RSA-KEX"] == "high" and r["TLS-CIPHER-RC4"] == "critical"


def cert(**kw):
    d = {"key_type": "RSA", "key_size": 2048, "sig_hash": "SHA256", "days_left": 200, "validity_days": 90,
         "self_signed": False, "subject": "x", "not_after": "2027-01-01"}
    d.update(kw)
    return d


def test_cert_classification_ladder():
    def r(d, ctx=None):
        return rules_of({"kind": "certificate", "location": "l", "details": d, "context": ctx or {}})
    assert r(cert(key_size=1024))["KEY-RSA-WEAK"] == "critical"
    assert r(cert())["KEY-RSA-2048"] == "high"
    for strong in (cert(key_size=3072), cert(key_size=4096), cert(key_type="EC", key_size=384, curve="P-384"),
                   cert(key_type="EC", key_size=521, curve="P-521")):
        assert r(strong)["KEY-CLASSICAL-STRONG"] == "medium"
    assert r(cert(key_type="EC", key_size=256, curve="P-256"))["KEY-CLASSICAL-TRANSITIONAL"] == "high"
    assert r(cert(key_type="Ed25519", key_size=256))["KEY-CLASSICAL-TRANSITIONAL"] == "high"
    assert r(cert(key_type="EC", key_size=256, curve="P-256"),
             {"origin": "network", "position": "intermediate"})["CERT-CA-P256"] == "high"
    assert r(cert(sig_hash="SHA1"))["CERT-SIG-WEAK"] == "critical"
    assert "CERT-SIG-WEAK" not in r(cert(sig_hash="SHA1", self_signed=True))
    assert r(cert(key_type="ML-DSA-65", key_size=None))["KEY-PQC"] == "info"


def test_firmware_root_of_trust_is_high():
    r = rules_of({"kind": "efi-cert", "location": "UEFI:KEK", "details": cert(efi_var="KEK")})
    assert r["FW-ROT-CLASSICAL"] == "high"


def test_baseline_unreachable_is_unverified():
    a_ok = tls()
    a_ok["id"] = "tls:h:443"
    assets, findings = finalize([a_ok], "nist", "es")
    base = {"findings": [dict(f) for f in findings] + [
        {"id": "TLS-LEGACY|tls:x:443", "asset_id": "tls:x:443", "severity": "high", "rule": "TLS-LEGACY"}]}
    d = diff_baseline(findings, base, assets)
    assert d["resolved"] == [] and len(d["unverified"]) == 1 and d["persisting"] >= 1


def test_public_ca_gating_and_interception():
    def r(ctx):
        d = cert(key_type="EC", key_size=256, curve="P-256", validity_days=398)
        return rules_of({"kind": "certificate", "location": "l", "details": d, "context": ctx})
    priv = r({"origin": "network", "position": "intermediate", "public_ca": False})
    assert "CERT-CA-P256" not in priv
    assert "CERT-CA-P256" in r({"origin": "network", "position": "intermediate", "public_ca": True})
    leaf_priv = r({"origin": "network", "position": "leaf", "public_ca": False})
    assert "CERT-VALIDITY-LONG" not in leaf_priv
    a = tls(public_ca=False)
    a["exposure"] = "external"
    assert rules_of(a)["TLS-CHAIN-NOT-PUBLIC"] == "medium"
    a["exposure"] = "internal"
    assert "TLS-CHAIN-NOT-PUBLIC" not in rules_of(a)


def test_merge_sources(tmp_path):
    import json
    from sslqlib.inventory import load_reports
    base = {"meta": {"label": "perimetro"}, "assets": [dict(tls(), id="tls:h:443", exposure="external")],
            "findings": []}
    p1 = tmp_path / "ext.json"
    p1.write_text(json.dumps(base))
    base2 = {"meta": {}, "assets": [dict(tls(), id="tls:h:443", exposure="internal", location="tls://h:443b")],
             "findings": []}
    p2 = tmp_path / "int.json"
    p2.write_text(json.dumps(base2))
    assets, metas = load_reports([str(p1), str(p2)])
    merged, findings = finalize(assets, "nist", "es")
    assert len(merged) == 1 and merged[0]["sources"] == ["perimetro", "int"]
    assert merged[0]["exposure"] == "external"
    assert findings and findings[0]["sources"] == ["perimetro", "int"]


def test_firmware_carving_small_ec_cert(tmp_path):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from sslqlib.hostscan import scan_firmware
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fw")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(k, hashes.SHA256()))
    img = tmp_path / "fw.bin"
    img.write_bytes(os.urandom(4096) + c.public_bytes(serialization.Encoding.DER) + os.urandom(4096))
    found = [a for a in scan_firmware(str(img)) if a["kind"] == "firmware-cert"]
    assert found and found[0]["details"]["curve"] == "P-256"
    assert rules_of(found[0])["FW-ROT-CLASSICAL"] == "high"


# ----------------------------------------------------------------- SSH rules and rendering

def ssh(host="h", kex=("mlkem768x25519-sha256",), macs=("hmac-sha2-256-etm@openssh.com",)):
    d = {"banner": "SSH-2.0-x", "kex": list(kex), "hostkey": [], "macs": list(macs),
         "analysis": analyze_ssh_algs(list(kex), [], [], list(macs))}
    return {"kind": "ssh-service", "id": f"ssh:{host}:22", "location": f"ssh://{host}:22", "details": d}


def report_of(assets, lang="es"):
    assets, findings = finalize(assets, "nist", lang)
    return {"meta": meta("nist", lang, {}), "summary": summarize(findings), "assets": assets, "findings": findings}


def test_ssh_sha1_mac_and_sntrup_only():
    r = rules_of(ssh(kex=["sntrup761x25519-sha512@openssh.com"], macs=["hmac-sha1", "umac-64@openssh.com"]))
    assert r["SSH-MAC-SHA1"] == "low" and r["SSH-MAC-WEAK"] == "medium"
    assert r["SSH-KEX-NOT-MLKEM"] == "low" and r["SSH-KEX-PQC"] == "info"
    ok = rules_of(ssh(kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512"]))
    assert "SSH-KEX-NOT-MLKEM" not in ok and "SSH-MAC-SHA1" not in ok
    assert "SSH-KEX-NOT-MLKEM" not in rules_of(ssh(kex=["curve25519-sha256"]))


def test_verbose_console_and_reports_show_each_assets_algorithms():
    rep = report_of([ssh("a", macs=["hmac-md5"]), ssh("b", macs=["umac-64@openssh.com"])])
    assert "hmac-md5" not in console(rep) and "Usa -v" in console(rep)
    assert "Usa -v" not in console(rep, True)
    for out in (console(rep, True), markdown(rep), html_report(rep)):
        assert "hmac-md5" in out and "umac-64@openssh.com" in out


def test_singular_and_plural():
    one = console(report_of([ssh(macs=["hmac-md5"])]))
    assert "1 activo inventariado " in one and "(1 activo afectado)" in one
    assert "2 assets inventoried" in console(report_of([ssh("a"), ssh("b")], "en"))


def test_classical_ssh_host_keys_are_high():
    a = ssh()
    a["details"]["hostkey"] = ["rsa-sha2-512", "ssh-ed25519"]
    f = {x["rule"]: x for x in evaluate(a)}["SSH-HOSTKEY-CLASSICAL"]
    assert (f["severity"], f["horizon"]) == ("high", "now")


def test_post_quantum_ssh_host_key():
    a = ssh()
    a["details"]["hostkey"] = ["ssh-mldsa44-ed25519"]
    r = rules_of(a)
    assert r["SSH-HOSTKEY-PQC"] == "info" and "SSH-HOSTKEY-CLASSICAL" not in r
    a["details"]["hostkey"].append("ssh-ed25519")
    f = {x["rule"]: x for x in evaluate(a)}
    assert f["SSH-HOSTKEY-CLASSICAL"]["detail"]["es"].startswith("ssh-ed25519.")


def test_ssh_p384_p521_host_keys_are_medium():
    a = ssh()
    a["details"]["hostkey"] = ["ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"]
    assert rules_of(a)["SSH-HOSTKEY-CLASSICAL"] == "medium"
    a["details"]["hostkey"].append("rsa-sha2-512")
    assert rules_of(a)["SSH-HOSTKEY-CLASSICAL"] == "high"
