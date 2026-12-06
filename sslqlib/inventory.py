"""Target parsing, scan orchestration and finding aggregation."""

import concurrent.futures
import datetime
import hashlib
import platform
import socket
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from . import __version__
from .certinfo import load_der_cert
from .rules import SEV_RANK, evaluate, localise
from .sshprobe import analyze_ssh_algs, scan_ssh
from .tlsprobe import STARTTLS_PORTS, scan_tls
from . import trust

SCHEME_PORTS = {"https": 443, "ssh": 22, "smtp": 25, "submission": 587, "smtps": 465, "imap": 143,
                "imaps": 993, "pop3": 110, "pop3s": 995, "ftp": 21, "ftps": 990, "ldap": 389,
                "ldaps": 636, "postgres": 5432, "postgresql": 5432, "tls": 443}
SCHEME_STARTTLS = {"smtp": "smtp", "submission": "smtp", "imap": "imap", "pop3": "pop3", "ftp": "ftp",
                   "ldap": "ldap", "postgres": "postgres", "postgresql": "postgres"}


def parse_target(t: str, starttls: Optional[str] = None) -> Dict:
    """Return {'host','port','service': 'tls'|'ssh', 'starttls', 'sni'}."""
    t = t.strip()
    if "://" not in t:
        t = "tls://" + t
    u = urlparse(t)
    scheme = u.scheme.lower()
    if scheme == "http":
        scheme = "https"
    host = u.hostname
    if not host:
        raise ValueError(f"invalid target: {t}")
    port = u.port or SCHEME_PORTS.get(scheme, 443)
    if scheme == "ssh" or (scheme == "tls" and port == 22):
        return {"host": host, "port": port, "service": "ssh"}
    proto = starttls or SCHEME_STARTTLS.get(scheme)
    if proto is None and scheme == "tls":
        proto = STARTTLS_PORTS.get(port)
    return {"host": host, "port": port, "service": "tls", "starttls": proto, "sni": host}


def parse_nmap_xml(path: str) -> List[Dict]:
    """Extract TLS/SSH services from an nmap -sV XML report."""
    out = []
    root = ET.parse(path).getroot()
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        addr = None
        names = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
        host = names[0] if names else addr
        for p in h.findall("ports/port"):
            if p.get("protocol") != "tcp":
                continue
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            port = int(p.get("portid"))
            svc = p.find("service")
            name = (svc.get("name") if svc is not None else "") or ""
            tunnel = (svc.get("tunnel") if svc is not None else "") or ""
            if name == "ssh":
                out.append({"host": host, "port": port, "service": "ssh"})
            elif tunnel == "ssl" or name in ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps") \
                    or "ssl" in name:
                out.append({"host": host, "port": port, "service": "tls", "starttls": None, "sni": host})
            elif port in STARTTLS_PORTS or name in ("smtp", "imap", "pop3", "ftp", "ldap", "postgresql"):
                proto = {"postgresql": "postgres"}.get(name, name) if name in (
                    "smtp", "imap", "pop3", "ftp", "ldap", "postgresql") else STARTTLS_PORTS[port]
                out.append({"host": host, "port": port, "service": "tls", "starttls": proto, "sni": host})
    return out


def _aid(kind: str, key: str) -> str:
    return f"{kind}:{key}"


def _exposure(t: Dict, scope: str) -> str:
    return scope if scope in ("internal", "external") else trust.exposure_of(t["host"])


def scan_target(t: Dict, timeout: float, scope: str = "auto", source: str = "") -> List[Dict]:
    assets = _scan_target(t, timeout, scope)
    exp = _exposure(t, scope)
    for a in assets:
        a["exposure"] = exp
        a["source"] = source
    return assets


def _scan_target(t: Dict, timeout: float, scope: str) -> List[Dict]:
    assets = []
    if t["service"] == "ssh":
        r = scan_ssh(t["host"], t["port"], timeout)
        if not r.get("error"):
            r["analysis"] = analyze_ssh_algs(r["kex"], r["hostkey"], r["ciphers"], r["macs"])
        assets.append({"id": _aid("ssh", f"{t['host']}:{t['port']}"), "kind": "ssh-service",
                       "location": f"ssh://{t['host']}:{t['port']}", "details": r})
        return assets
    r = scan_tls(t["host"], t["port"], timeout, t.get("starttls"), t.get("sni"))
    chain = r.pop("chain_der", []) or []
    sid = _aid("tls", f"{t['host']}:{t['port']}")
    loc = f"{t['starttls'] + '+' if t.get('starttls') else ''}tls://{t['host']}:{t['port']}"
    r["certificate_chain"] = []
    assets.append({"id": sid, "kind": "tls-service", "location": loc, "details": r})
    infos = [ci for ci in (load_der_cert(d) for d in chain) if ci]
    public = trust.is_public_chain(infos) if infos else None
    r["public_ca"] = public
    for i, ci in enumerate(infos):
        if i == 0:
            pos = "leaf"
        else:
            pos = "root" if ci.get("self_signed") else "intermediate"
        r["certificate_chain"].append(ci["sha256"])
        assets.append({"id": _aid("cert", ci["sha256"]), "kind": "certificate", "location": loc,
                       "details": ci, "context": {"origin": "network", "position": pos, "service": sid,
                                                  "public_ca": public}})
    return assets


def scan_network(targets: List[Dict], timeout: float, threads: int, progress=None, scope: str = "auto",
                 source: str = "") -> List[Dict]:
    assets = []
    trust.store()  # load the trust store once before threads start
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = {ex.submit(scan_target, t, timeout, scope, source): t for t in targets}
        for f in concurrent.futures.as_completed(futs):
            t = futs[f]
            try:
                res = f.result()
            except Exception as e:  # noqa: BLE001
                res = [{"id": _aid(t["service"], f"{t['host']}:{t['port']}"),
                        "kind": f"{t['service']}-service", "location": f"{t['host']}:{t['port']}",
                        "details": {"error": f"{type(e).__name__}: {e}"}, "source": source,
                        "exposure": scope if scope != "auto" else "unknown"}]
            if progress:
                progress(t, res)
            assets.extend(res)
    return assets


def finalize(assets: List[Dict], profile: str, lang: str) -> Tuple[List[Dict], List[Dict]]:
    """Assign stable ids to host assets, merge duplicate certificates and evaluate rules."""
    merged: Dict[str, Dict] = {}
    for a in assets:
        if "id" not in a:
            d = a.get("details", {})
            key = d.get("sha256") or d.get("fingerprint") or hashlib.sha256(
                (a["kind"] + a["location"]).encode()).hexdigest()[:24]
            prefix = {"efi-cert": "efi", "firmware-cert": "fw"}.get(a["kind"], a["kind"])
            a["id"] = _aid(prefix, key if a["kind"] != "ssh-key" else f"{key}@{a['location']}")
        a.setdefault("sources", [a.get("source") or "-"])
        if a["id"] in merged:
            m = merged[a["id"]]
            locs = m.setdefault("locations", [m["location"]])
            for loc in a.get("locations", [a["location"]]):
                if loc not in locs:
                    locs.append(loc)
            for src in a["sources"]:
                if src not in m["sources"]:
                    m["sources"].append(src)
            # a certificate seen from outside is externally exposed
            if a.get("exposure") == "external":
                m["exposure"] = "external"
            continue
        merged[a["id"]] = a
    findings = []
    for a in merged.values():
        for f in evaluate(a, profile):
            lf = localise(f, lang)
            lf["asset_id"] = a["id"]
            lf["asset_kind"] = a["kind"]
            lf["location"] = a["location"]
            lf["exposure"] = a.get("exposure", "unknown")
            lf["sources"] = a.get("sources", [])
            lf["id"] = f"{lf['rule']}|{a['id']}"
            findings.append(lf)
    findings.sort(key=lambda x: (SEV_RANK[x["severity"]], x["rule"], x["location"]))
    return list(merged.values()), findings


def summarize(findings: List[Dict]) -> Dict:
    sev = {s: 0 for s in SEV_RANK}
    hz: Dict[str, int] = {}
    for f in findings:
        sev[f["severity"]] += 1
        if f["severity"] != "info":
            hz[f["horizon"]] = hz.get(f["horizon"], 0) + 1
    return {"by_severity": sev, "by_horizon": hz}


def diff_baseline(findings: List[Dict], baseline: Dict, assets: List[Dict] = ()) -> Dict:
    """Compare with a previous run. Findings of assets that are now unreachable (or were not
    scanned this time) are reported as 'unverified', never as resolved."""
    old = {f["id"]: f for f in baseline.get("findings", []) if f.get("severity") != "info"}
    new = {f["id"]: f for f in findings if f.get("severity") != "info"}
    ok_assets = {a["id"] for a in assets if not a.get("details", {}).get("error")}
    gone = [old[k] for k in old if k not in new]
    return {
        "baseline_date": baseline.get("meta", {}).get("generated"),
        "new": [new[k] for k in new if k not in old],
        "resolved": [f for f in gone if f["asset_id"] in ok_assets],
        "unverified": [f for f in gone if f["asset_id"] not in ok_assets],
        "persisting": len([k for k in new if k in old]),
    }


def meta(profile: str, lang: str, scope: Dict) -> Dict:
    return {
        "tool": "sslq", "version": __version__,
        "generated": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        "profile": profile, "lang": lang, "scanner_host": socket.gethostname(),
        "platform": platform.platform(), "scope": scope,
    }


def load_reports(paths: List[str]) -> Tuple[List[Dict], List[Dict]]:
    """Load previous sslq JSON reports for consolidation. Returns (assets, metas)."""
    import json
    import os
    assets, metas = [], []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            r = json.load(fh)
        m = r.get("meta", {})
        default_src = m.get("label") or os.path.splitext(os.path.basename(p))[0]
        metas.append({"file": p, "label": default_src, "generated": m.get("generated"),
                      "profile": m.get("profile"), "scope": m.get("scope")})
        for a in r.get("assets", []):
            a = dict(a)
            srcs = a.pop("sources", None) or [a.get("source") or default_src]
            a["source"] = srcs[0] if srcs[0] != "-" else default_src
            a["sources"] = [s if s != "-" else default_src for s in srcs]
            assets.append(a)
    return assets, metas
