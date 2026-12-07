"""Console, Markdown, HTML and CycloneDX CBOM output."""

import html
import json
import uuid
from collections import OrderedDict
from typing import Dict, List, Optional

from .rules import HORIZONS, SEVERITIES

L = {
    "es": {
        "title": "Inventario criptográfico y plan de transición poscuántica",
        "generated": "Generado", "profile": "Perfil", "scope": "Alcance",
        "exec": "Resumen ejecutivo", "nsa": "Alineación con la NSA (2/12/2026)",
        "step1": "Paso 1 - Inventariar dependencias criptográficas",
        "step2": "Paso 2 - Evaluar el riesgo",
        "step3": "Paso 3 - Priorizar e implementar",
        "plan": "Plan de acción por horizonte", "findings": "Detalle de hallazgos",
        "inventory": "Inventario", "services": "Servicios de red", "certs": "Certificados",
        "keys": "Claves", "firmware": "Firmware y Secure Boot", "baseline": "Cambios respecto al escaneo anterior",
        "coverage": "Cobertura y tareas fuera del alcance automático",
        "refs": "Referencias", "sev": "Severidad", "rule": "Regla", "asset": "Activo", "action": "Acción",
        "affected": "activos afectados", "affected_one": "activo afectado",
        "hint_verbose": "Usa -v para ver los algoritmos afectados y cómo corregirlos.", "location": "Ubicación", "groups": "Grupos TLS 1.3",
        "versions": "Versiones", "kex_pqc": "KEX poscuántico", "yes": "sí", "no": "no",
        "key": "Clave", "sig": "Firma", "expires": "Caduca", "subject": "Sujeto", "issuer": "Emisor",
        "new": "Nuevos", "resolved": "Resueltos", "persisting": "Persisten", "unverified": "Sin verificar (activo no accesible o fuera de alcance)", "none": "Ninguno",
        "kind": "Tipo", "count": "Número", "why": "Motivo", "by_source": "Por origen del escaneo",
        "source": "Origen", "exposure": "Exposición", "assets": "Activos", "merged": "Informes consolidados",
        "exp": {"external": "externo", "internal": "interno", "host": "host", "unknown": "desconocido"},
        "assets_total": "activos inventariados", "assets_total_one": "activo inventariado", "no_findings": "Sin hallazgos.",
        "disclaimer": ("Herramienta de apoyo al inventario. Los plazos y criterios proceden de las referencias "
                       "citadas; verifique su vigencia y adapte la clasificación a la vida útil de sus datos "
                       "(teorema de Mosca: X + Y > Z). La severidad la asigna sslq con criterio propio: no es una "
                       "clasificación oficial de la NSA ni del NIST."),
    },
    "en": {
        "title": "Cryptographic inventory and post-quantum transition plan",
        "generated": "Generated", "profile": "Profile", "scope": "Scope",
        "exec": "Executive summary", "nsa": "Alignment with NSA (2026-12-02)",
        "step1": "Step 1 - Inventory cryptographic dependencies",
        "step2": "Step 2 - Assess risk",
        "step3": "Step 3 - Prioritise and implement",
        "plan": "Action plan by horizon", "findings": "Findings detail",
        "inventory": "Inventory", "services": "Network services", "certs": "Certificates",
        "keys": "Keys", "firmware": "Firmware and Secure Boot", "baseline": "Changes since previous scan",
        "coverage": "Coverage and tasks outside automated scope",
        "refs": "References", "sev": "Severity", "rule": "Rule", "asset": "Asset", "action": "Action",
        "affected": "affected assets", "affected_one": "affected asset",
        "hint_verbose": "Use -v to see the affected algorithms and how to fix them.", "location": "Location", "groups": "TLS 1.3 groups",
        "versions": "Versions", "kex_pqc": "PQ key exchange", "yes": "yes", "no": "no",
        "key": "Key", "sig": "Signature", "expires": "Expires", "subject": "Subject", "issuer": "Issuer",
        "new": "New", "resolved": "Resolved", "persisting": "Persisting", "unverified": "Unverified (asset unreachable or out of scope)", "none": "None",
        "kind": "Kind", "count": "Count", "why": "Why", "by_source": "By scan source",
        "source": "Source", "exposure": "Exposure", "assets": "Assets", "merged": "Consolidated reports",
        "exp": {"external": "external", "internal": "internal", "host": "host", "unknown": "unknown"},
        "assets_total": "assets inventoried", "assets_total_one": "asset inventoried", "no_findings": "No findings.",
        "disclaimer": ("Inventory support tool. Dates and criteria come from the cited references; verify they "
                       "are current and adapt the classification to your data lifetime (Mosca: X + Y > Z). Severity is "
                       "assigned by sslq: it is not an official NSA or NIST rating."),
    },
}

SEV_LABEL = {
    "es": {"critical": "CRÍTICO", "high": "ALTO", "medium": "MEDIO", "low": "BAJO", "info": "INFO"},
    "en": {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"},
}

COVERAGE = {
    "es": [
        ("Servicios TLS (directo y STARTTLS) y SSH", "Automático (red)"),
        ("Certificados, claves y sshd_config en servidores", "Automático (--host / colector Windows)"),
        ("Claves de Secure Boot (PK/KEK/db)", "Automático (--efi / colector Windows)"),
        ("Certificados embebidos en imagenes de firmware", "Heurístico (--firmware)"),
        ("IPsec/IKEv2, OpenVPN, WireGuard, VPN propietarias", "Manual: ike-scan, configuración y fabricante"),
        ("Criptografia en código y binarios propios (CBOM de software)", "Manual: SAST/cbomkit sobre repositorios"),
        ("HSM, PKI interna, gestores de secretos, cifrado en reposo", "Manual: exportar inventario de la PKI/HSM"),
        ("Firma de código, S/MIME, DKIM, firma electrónica, JWT", "Manual: revisar pipelines y servicios"),
        ("Requisitos CNSA 2.0 en compras", "Proceso: cláusulas contractuales"),
        ("Preparación PQC de proveedores", "Proceso: cuestionario y hoja de ruta por proveedor"),
        ("Seguimiento y reporte continuo", "Repetir el escaneo con --baseline y conservar los JSON"),
    ],
    "en": [
        ("TLS services (direct and STARTTLS) and SSH", "Automated (network)"),
        ("Certificates, keys and sshd_config on servers", "Automated (--host / Windows collector)"),
        ("Secure Boot keys (PK/KEK/db)", "Automated (--efi / Windows collector)"),
        ("Certificates embedded in firmware images", "Heuristic (--firmware)"),
        ("IPsec/IKEv2, OpenVPN, WireGuard, proprietary VPNs", "Manual: ike-scan, configuration and vendor"),
        ("Crypto in in-house code and binaries (software CBOM)", "Manual: SAST/cbomkit on repositories"),
        ("HSM, internal PKI, secret managers, encryption at rest", "Manual: export PKI/HSM inventory"),
        ("Code signing, S/MIME, DKIM, e-signature, JWT", "Manual: review pipelines and services"),
        ("CNSA 2.0 requirements in procurement", "Process: contract clauses"),
        ("Vendor PQC readiness", "Process: per-vendor questionnaire and roadmap"),
        ("Continuous tracking and reporting", "Re-run with --baseline and keep the JSON files"),
    ],
}

HORIZON_ORDER = ["now", "2027-03-15", "plan-2030", "plan-2035", "monitor"]


class C:
    R, Y, G, B, CY, BO, E = "\033[91m", "\033[93m", "\033[92m", "\033[94m", "\033[96m", "\033[1m", "\033[0m"

    @classmethod
    def off(cls):
        for k in ("R", "Y", "G", "B", "CY", "BO", "E"):
            setattr(cls, k, "")


SEV_COLOR = {"critical": "R", "high": "R", "medium": "Y", "low": "B", "info": "G"}


def _plural(t: Dict, key: str, n: int) -> str:
    return t[key + "_one"] if n == 1 else t[key]


def _shared_detail(g: Dict) -> Optional[str]:
    """The group's detail if every item has the same one, else None (then it is shown per item)."""
    details = {item[3] for item in g["items"]}
    return details.pop() if len(details) == 1 else None


def group_actions(findings: List[Dict]) -> "OrderedDict[str, List[Dict]]":
    """horizon -> list of {rule, severity, title, action, locations}"""
    out: "OrderedDict[str, OrderedDict]" = OrderedDict((h, OrderedDict()) for h in HORIZON_ORDER)
    for f in findings:
        if f["severity"] == "info":
            continue
        g = out[f["horizon"]].setdefault(f["rule"], {
            "rule": f["rule"], "severity": f["severity"], "title": f.get("group_title") or f["title"],
            "action": f["action"], "deadline": f.get("deadline"),
            "refs": f.get("refs", []), "locations": [], "items": []})
        if f["location"] not in g["locations"]:
            g["locations"].append(f["location"])
        g["items"].append((f["location"], f["title"], f.get("exposure", "unknown"), f["detail"]))
        if SEVERITIES.index(f["severity"]) < SEVERITIES.index(g["severity"]):
            g["severity"] = f["severity"]
    return OrderedDict((h, sorted(v.values(), key=lambda x: SEVERITIES.index(x["severity"])))
                       for h, v in out.items() if v)


def source_table(report: Dict) -> List[Dict]:
    """Per scan source: exposure mix, asset count and CRITICAL/HIGH/MEDIUM counts."""
    rows: "OrderedDict[str, Dict]" = OrderedDict()
    amap = {a["id"]: a for a in report["assets"]}
    for a in report["assets"]:
        for src in a.get("sources") or [a.get("source") or "-"]:
            r = rows.setdefault(src, {"source": src, "exposure": set(), "assets": 0,
                                      "critical": 0, "high": 0, "medium": 0})
            r["assets"] += 1
            r["exposure"].add(a.get("exposure", "unknown"))
    for f in report["findings"]:
        a = amap.get(f["asset_id"], {})
        for src in a.get("sources") or [a.get("source") or "-"]:
            if src in rows and f["severity"] in ("critical", "high", "medium"):
                rows[src][f["severity"]] += 1
    return list(rows.values())


def _kind_counts(assets):
    c: Dict[str, int] = {}
    for a in assets:
        c[a["kind"]] = c.get(a["kind"], 0) + 1
    return c


# --------------------------------------------------------------------------- console

def console(report: Dict, verbose: bool = False) -> str:
    lang = report["meta"]["lang"]
    t, sl = L[lang], SEV_LABEL[lang]
    lines = [f"\n{C.BO}{'=' * 78}{C.E}", f"{C.BO}{C.CY}sslq - {t['title']}{C.E}",
             f"{t['profile']}: {report['meta']['profile']}   {t['generated']}: {report['meta']['generated']}",
             f"{C.BO}{'=' * 78}{C.E}"]
    for a in report["assets"]:
        d = a.get("details", {})
        if a["kind"] == "tls-service":
            if d.get("error"):
                lines.append(f"{C.R}[!] {a['location']}: {d['error']}{C.E}")
                continue
            pqc = [g for g in d.get("supported_groups", []) if "MLKEM" in g]
            col = C.G if pqc else C.Y
            lines.append(f"{C.BO}{a['location']}{C.E}  {', '.join(d.get('versions', []))}")
            lines.append(f"   {col}{t['kex_pqc']}: {', '.join(pqc) if pqc else t['no']}{C.E}"
                         f"   pref: {d.get('preferred_group')}")
            if verbose:
                lines.append(f"   {t['groups']}: {', '.join(d.get('supported_groups', []))}")
        elif a["kind"] == "ssh-service":
            if d.get("error"):
                lines.append(f"{C.R}[!] {a['location']}: {d['error']}{C.E}")
                continue
            pqc = (d.get("analysis") or {}).get("pqc_kex") or []
            col = C.G if pqc else C.Y
            lines.append(f"{C.BO}{a['location']}{C.E}  {d.get('banner', '')}")
            lines.append(f"   {col}{t['kex_pqc']}: {', '.join(pqc) if pqc else t['no']}{C.E}")
    s = report["summary"]["by_severity"]
    lines.append(f"\n{C.BO}{t['exec']}{C.E}: {len(report['assets'])} {_plural(t, 'assets_total', len(report['assets']))} | " + " | ".join(
        f"{getattr(C, SEV_COLOR[k])}{sl[k]} {s[k]}{C.E}" for k in SEVERITIES))
    srcs = source_table(report)
    if len(srcs) > 1:
        lines.append(f"{C.BO}{t['by_source']}{C.E}:")
        for r in srcs:
            ex = "/".join(t["exp"].get(x, x) for x in sorted(r["exposure"]))
            lines.append(f"   {r['source']:<24} {ex:<18} {r['assets']:>5} | {sl['critical']} {r['critical']} "
                         f"{sl['high']} {r['high']} {sl['medium']} {r['medium']}")
    for h, items in group_actions(report["findings"]).items():
        lines.append(f"\n{C.BO}[{HORIZONS[h][lang]}]{C.E}")
        for g in items:
            col = getattr(C, SEV_COLOR[g["severity"]])
            lines.append(f"  {col}{sl[g['severity']]:<8}{C.E} {g['title']}  ({len(g['locations'])} {_plural(t, 'affected', len(g['locations']))})")
            if verbose:
                for loc, tt, ex, detail in g["items"][:10]:
                    lines.append(f"           - {loc}  ({t['exp'].get(ex, ex)})  [{tt}]")
                    for dl in detail.splitlines():
                        lines.append(f"             {dl}")
                if len(g["items"]) > 10:
                    lines.append(f"           - ... (+{len(g['items']) - 10})")
                for al in g["action"].splitlines():
                    lines.append(f"           > {al}")
    if not verbose and group_actions(report["findings"]):
        lines.append(f"\n{t['hint_verbose']}")
    if report.get("baseline"):
        b = report["baseline"]
        lines.append(f"\n{C.BO}{t['baseline']}{C.E}: {t['new']} {len(b['new'])} | {t['resolved']} "
                     f"{len(b['resolved'])} | {t['persisting']} {b['persisting']} | {t['unverified']} {len(b.get('unverified', []))}")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- markdown

def _md_escape(s) -> str:
    return str(s if s is not None else "-").replace("|", "\\|").replace("\n", "<br>")


def markdown(report: Dict) -> str:
    lang = report["meta"]["lang"]
    t, sl = L[lang], SEV_LABEL[lang]
    m = report["meta"]
    out = [f"# {t['title']}", "",
           f"- {t['generated']}: {m['generated']} (sslq {m['version']})",
           f"- {t['profile']}: `{m['profile']}`",
           f"- {t['scope']}: {json.dumps(m['scope'], ensure_ascii=False)}", "", f"> {t['disclaimer']}", "",
           f"## {t['exec']}", ""]
    s = report["summary"]["by_severity"]
    out.append("| " + " | ".join(sl[k] for k in SEVERITIES) + " |")
    out.append("|" + "---|" * len(SEVERITIES))
    out.append("| " + " | ".join(str(s[k]) for k in SEVERITIES) + " |")
    out += ["", f"## {t['nsa']}", "", f"### {t['step1']}", "", f"| {t['kind']} | {t['count']} |", "|---|---|"]
    for k, v in _kind_counts(report["assets"]).items():
        out.append(f"| {k} | {v} |")
    srcs = source_table(report)
    out += ["", f"#### {t['by_source']}", "", f"| {t['source']} | {t['exposure']} | {t['assets']} | {sl['critical']} | "
            f"{sl['high']} | {sl['medium']} |", "|---|---|---|---|---|---|"]
    for r in srcs:
        out.append(f"| {r['source']} | {'/'.join(t['exp'].get(x, x) for x in sorted(r['exposure']))} | {r['assets']} | "
                   f"{r['critical']} | {r['high']} | {r['medium']} |")
    out += ["", f"### {t['step2']}", "",
            f"{sum(s[k] for k in ('critical', 'high'))} {sl['critical']}/{sl['high']}, {s['medium']} "
            f"{sl['medium']}, {s['low']} {sl['low']}.", "", f"### {t['step3']}", ""]
    for h, items in group_actions(report["findings"]).items():
        out += [f"#### {HORIZONS[h][lang]}", ""]
        for g in items:
            dl = f" - deadline {g['deadline']}" if g.get("deadline") else ""
            out.append(f"**[{sl[g['severity']]}] {g['title']}** ({len(g['locations'])} {_plural(t, 'affected', len(g['locations']))}{dl})")
            out.append("")
            shared = _shared_detail(g)
            if shared is not None:
                out.append(f"{t['why']}: {shared}")
                out.append("")
            out.append("```")
            out.append(g["action"])
            out.append("```")
            out.append("")
            for loc, tt, ex, detail in g["items"][:100]:
                extra = f": {detail}" if shared is None else ""
                out.append(f"- `{loc}` ({t['exp'].get(ex, ex)}) - {tt}{extra}")
            if len(g["items"]) > 100:
                out.append(f"- ... (+{len(g['items']) - 100})")
            out.append("")
    if report.get("baseline"):
        b = report["baseline"]
        out += [f"## {t['baseline']}", "", f"- {t['new']}: {len(b['new'])}", f"- {t['resolved']}: "
                f"{len(b['resolved'])}", f"- {t['persisting']}: {b['persisting']}",
                f"- {t['unverified']}: {len(b.get('unverified', []))}", ""]
        for f in b["new"]:
            out.append(f"- + [{sl[f['severity']]}] {f['title']} - `{f['location']}`")
        for f in b["resolved"]:
            out.append(f"- - [{sl[f['severity']]}] {f['title']} - `{f['location']}`")
        out.append("")
    out += [f"## {t['findings']}", "", f"| {t['sev']} | {t['rule']} | {t['asset']} | Finding |", "|---|---|---|---|"]
    for f in report["findings"]:
        out.append(f"| {sl[f['severity']]} | {f['rule']} | `{_md_escape(f['location'])}` | {_md_escape(f['title'])} |")
    out += ["", f"## {t['inventory']}", "", f"### {t['services']}", "",
            f"| {t['location']} | {t['versions']} | {t['groups']} | {t['kex_pqc']} |", "|---|---|---|---|"]
    for a in report["assets"]:
        d = a["details"]
        if a["kind"] == "tls-service":
            pqc = [g for g in d.get("supported_groups", []) if "MLKEM" in g]
            out.append(f"| `{a['location']}` | {_md_escape(', '.join(d.get('versions', [])) or d.get('error'))} | "
                       f"{_md_escape(', '.join(d.get('supported_groups', [])))} | {', '.join(pqc) or t['no']} |")
        elif a["kind"] == "ssh-service":
            pqc = (d.get("analysis") or {}).get("pqc_kex") or []
            out.append(f"| `{a['location']}` | {_md_escape(d.get('banner') or d.get('error'))} | "
                       f"{_md_escape(', '.join(d.get('kex', [])))} | {', '.join(pqc) or t['no']} |")
    out += ["", f"### {t['certs']}", "",
            f"| {t['subject']} | {t['issuer']} | {t['key']} | {t['sig']} | {t['expires']} | {t['location']} |",
            "|---|---|---|---|---|---|"]
    for a in report["assets"]:
        if a["kind"] in ("certificate", "efi-cert", "firmware-cert"):
            d = a["details"]
            key = d.get("key_type", "?") + (f" {d['curve']}" if d.get("curve") else
                                            (f"-{d['key_size']}" if d.get("key_size") else ""))
            out.append(f"| {_md_escape(d.get('subject'))} | {_md_escape(d.get('issuer'))} | {key} | "
                       f"{_md_escape(d.get('sig_alg'))} | {d.get('not_after', '-')[:10]} | `{_md_escape(a['location'])}` |")
    out += ["", f"### {t['keys']}", "", f"| {t['kind']} | {t['key']} | {t['location']} |", "|---|---|---|"]
    for a in report["assets"]:
        if a["kind"] in ("ssh-key", "private-key", "public-key"):
            d = a["details"]
            out.append(f"| {a['kind']} | {d.get('key_type')} {d.get('key_size') or ''} | `{_md_escape(a['location'])}` |")
    out += ["", f"## {t['coverage']}", "", "| | |", "|---|---|"]
    for k, v in COVERAGE[lang]:
        out.append(f"| {k} | {v} |")
    refs = sorted({r for f in report["findings"] for r in f.get("refs", [])})
    out += ["", f"## {t['refs']}", ""] + [f"- {r}" for r in refs] + [""]
    return "\n".join(out)


# --------------------------------------------------------------------------- html

CSS = """
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;color:#1d2430;background:#f5f6f8}
main{max-width:1180px;margin:0 auto;padding:32px 24px}
h1{font-size:26px;margin:0 0 6px} h2{font-size:20px;margin-top:36px;border-bottom:2px solid #dfe3ea;padding-bottom:6px}
h3{font-size:16px;margin-top:22px} .meta{color:#5b6575;font-size:13px}
.note{background:#fff;border-left:4px solid #0066CC;padding:10px 14px;font-size:13px;color:#3a4352;margin:16px 0}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}
.card{background:#fff;border-radius:8px;padding:12px 18px;min-width:110px;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.card b{display:block;font-size:26px} .card span{font-size:12px;color:#5b6575;text-transform:uppercase;letter-spacing:.04em}
.sev{display:inline-block;font-size:11px;font-weight:700;padding:2px 7px;border-radius:4px;color:#fff;letter-spacing:.03em}
.critical{background:#b3261e}.high{background:#e0611a}.medium{background:#c79100}.low{background:#3b6fb6}.info{background:#2e7d4f}
.cbar.critical,.cbar.high,.cbar.medium,.cbar.low,.cbar.info{height:4px;border-radius:2px;margin-top:8px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;margin:8px 0}
th,td{padding:7px 9px;border-bottom:1px solid #e6e9ef;text-align:left;vertical-align:top}
th{background:#eef1f5;font-weight:600}
code,pre{font-family:SFMono-Regular,Consolas,monospace;font-size:12px}
pre{background:#1f2633;color:#e8ecf3;padding:10px 12px;border-radius:6px;white-space:pre-wrap;margin:6px 0}
details{background:#fff;border-radius:8px;margin:8px 0;padding:10px 14px;box-shadow:0 1px 2px rgba(0,0,0,.05)}
summary{cursor:pointer;font-weight:600} .locs{font-size:12px;color:#3a4352;line-height:1.7}
.why{font-size:13px;color:#3a4352;margin:6px 0} .ok{color:#2e7d4f;font-weight:600} .bad{color:#b3261e;font-weight:600}
.dl{font-size:12px;color:#5b6575;font-weight:400}
.exp{display:inline-block;font-size:10px;padding:1px 6px;border-radius:3px;border:1px solid #c5ccd8;color:#3a4352;min-width:58px;text-align:center}
.exp.external{border-color:#b3261e;color:#b3261e}.exp.internal{border-color:#3b6fb6;color:#3b6fb6}.exp.host{border-color:#2e7d4f;color:#2e7d4f}
"""


def _e(s) -> str:
    return html.escape(str(s if s is not None else "-"))


def html_report(report: Dict) -> str:
    lang = report["meta"]["lang"]
    t, sl = L[lang], SEV_LABEL[lang]
    m = report["meta"]
    s = report["summary"]["by_severity"]
    p = [f"<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'>"
         f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>sslq - {_e(t['title'])}</title>"
         f"<style>{CSS}</style></head><body><main>",
         f"<h1>{_e(t['title'])}</h1>",
         f"<div class='meta'>{_e(t['generated'])}: {_e(m['generated'])} &middot; sslq {_e(m['version'])} &middot; "
         f"{_e(t['profile'])}: <code>{_e(m['profile'])}</code></div>",
         f"<div class='note'>{_e(t['disclaimer'])}</div>",
         f"<h2>{_e(t['exec'])}</h2><div class='cards'>",
         f"<div class='card'><b>{len(report['assets'])}</b><span>{_e(_plural(t, 'assets_total', len(report['assets'])))}</span></div>"]
    for k in SEVERITIES:
        p.append(f"<div class='card'><b>{s[k]}</b><span>{sl[k]}</span><div class='cbar {k}'></div></div>")
    p.append("</div>")
    # NSA alignment
    p.append(f"<h2>{_e(t['nsa'])}</h2><h3>{_e(t['step1'])}</h3><table><tr><th>{_e(t['kind'])}</th>"
             f"<th>{_e(t['count'])}</th></tr>")
    for k, v in _kind_counts(report["assets"]).items():
        p.append(f"<tr><td>{_e(k)}</td><td>{v}</td></tr>")
    p.append(f"</table><h3>{_e(t['by_source'])}</h3><table><tr><th>{_e(t['source'])}</th><th>{_e(t['exposure'])}</th>"
             f"<th>{_e(t['assets'])}</th><th>{sl['critical']}</th><th>{sl['high']}</th><th>{sl['medium']}</th></tr>")
    for r in source_table(report):
        ex = " ".join(f"<span class='exp {x}'>{_e(t['exp'].get(x, x))}</span>" for x in sorted(r["exposure"]))
        p.append(f"<tr><td>{_e(r['source'])}</td><td>{ex}</td><td>{r['assets']}</td><td>{r['critical']}</td>"
                 f"<td>{r['high']}</td><td>{r['medium']}</td></tr>")
    p.append(f"</table><h3>{_e(t['step2'])}</h3><p>{sum(s[k] for k in ('critical', 'high'))} "
             f"{sl['critical']}/{sl['high']} &middot; {s['medium']} {sl['medium']} &middot; {s['low']} {sl['low']}</p>")
    p.append(f"<h3>{_e(t['step3'])}</h3>")
    groups = group_actions(report["findings"])
    if not groups:
        p.append(f"<p>{_e(t['no_findings'])}</p>")
    for h, items in groups.items():
        p.append(f"<h3>{_e(HORIZONS[h][lang])}</h3>")
        for g in items:
            dl = f" <span class='dl'>&middot; deadline {_e(g['deadline'])}</span>" if g.get("deadline") else ""
            shared = _shared_detail(g)
            why = f"<div class='why'>{_e(shared)}</div>" if shared is not None else ""
            p.append(f"<details><summary><span class='sev {g['severity']}'>{sl[g['severity']]}</span> "
                     f"{_e(g['title'])} <span class='dl'>({len(g['locations'])} {_e(_plural(t, 'affected', len(g['locations'])))})</span>{dl}"
                     f"</summary>{why}<pre>{_e(g['action'])}</pre>"
                     f"<div class='locs'>" + "<br>".join(f"<span class='exp {ex}'>{_e(t['exp'].get(ex, ex))}</span> <code>{_e(l)}</code> &middot; {_e(tt)}"
                                  + (f": {_e(det)}" if shared is None else "")
                                  for l, tt, ex, det in g["items"][:300])
                     + "</div>" + (f"<div class='why'>{_e('; '.join(g['refs']))}</div>" if g["refs"] else "")
                     + "</details>")
    if report.get("baseline"):
        b = report["baseline"]
        p.append(f"<h2>{_e(t['baseline'])}</h2><p>{_e(t['new'])}: {len(b['new'])} &middot; {_e(t['resolved'])}: "
                 f"{len(b['resolved'])} &middot; {_e(t['persisting'])}: {b['persisting']} &middot; {_e(t['unverified'])}: "
                 f"{len(b.get('unverified', []))}</p><table>")
        for f in b["new"]:
            p.append(f"<tr><td class='bad'>+</td><td><span class='sev {f['severity']}'>{sl[f['severity']]}</span></td>"
                     f"<td>{_e(f['title'])}</td><td><code>{_e(f['location'])}</code></td></tr>")
        for f in b["resolved"]:
            p.append(f"<tr><td class='ok'>-</td><td><span class='sev {f['severity']}'>{sl[f['severity']]}</span></td>"
                     f"<td>{_e(f['title'])}</td><td><code>{_e(f['location'])}</code></td></tr>")
        p.append("</table>")
    # Inventory tables
    p.append(f"<h2>{_e(t['inventory'])}</h2><h3>{_e(t['services'])}</h3><table><tr><th>{_e(t['location'])}</th>"
             f"<th>{_e(t['versions'])}</th><th>{_e(t['groups'])} / KEX</th><th>{_e(t['kex_pqc'])}</th></tr>")
    for a in report["assets"]:
        d = a["details"]
        if a["kind"] == "tls-service":
            pqc = [g for g in d.get("supported_groups", []) if "MLKEM" in g]
            p.append(f"<tr><td><code>{_e(a['location'])}</code></td><td>{_e(', '.join(d.get('versions', [])) or d.get('error'))}"
                     f"</td><td>{_e(', '.join(d.get('supported_groups', [])))}</td><td class='{'ok' if pqc else 'bad'}'>"
                     f"{_e(', '.join(pqc) or t['no'])}</td></tr>")
        elif a["kind"] == "ssh-service":
            pqc = (d.get("analysis") or {}).get("pqc_kex") or []
            p.append(f"<tr><td><code>{_e(a['location'])}</code></td><td>{_e(d.get('banner') or d.get('error'))}</td>"
                     f"<td>{_e(', '.join(d.get('kex', [])))}</td><td class='{'ok' if pqc else 'bad'}'>"
                     f"{_e(', '.join(pqc) or t['no'])}</td></tr>")
    p.append("</table>")
    for title, kinds in ((t["certs"], ("certificate",)), (t["firmware"], ("efi-cert", "firmware-cert"))):
        rows = [a for a in report["assets"] if a["kind"] in kinds]
        if not rows:
            continue
        p.append(f"<h3>{_e(title)}</h3><table><tr><th>{_e(t['subject'])}</th><th>{_e(t['issuer'])}</th>"
                 f"<th>{_e(t['key'])}</th><th>{_e(t['sig'])}</th><th>{_e(t['expires'])}</th><th>{_e(t['location'])}</th></tr>")
        for a in rows:
            d = a["details"]
            key = d.get("key_type", "?") + (f" {d['curve']}" if d.get("curve") else
                                            (f"-{d['key_size']}" if d.get("key_size") else ""))
            loc = a["location"] if a["kind"] != "efi-cert" else f"{a['location']} ({d.get('efi_var')})"
            p.append(f"<tr><td>{_e(d.get('subject'))}</td><td>{_e(d.get('issuer'))}</td><td>{_e(key)}</td>"
                     f"<td>{_e(d.get('sig_alg'))}</td><td>{_e((d.get('not_after') or '-')[:10])}</td>"
                     f"<td><code>{_e(loc)}</code></td></tr>")
        p.append("</table>")
    rows = [a for a in report["assets"] if a["kind"] in ("ssh-key", "private-key", "public-key", "ssh-config")]
    if rows:
        p.append(f"<h3>{_e(t['keys'])}</h3><table><tr><th>{_e(t['kind'])}</th><th>{_e(t['key'])}</th>"
                 f"<th>{_e(t['location'])}</th></tr>")
        for a in rows:
            d = a["details"]
            k = (f"{d.get('key_type')} {d.get('key_size') or ''}" if a["kind"] != "ssh-config"
                 else ", ".join(f"{x}={','.join(v) if isinstance(v, list) else v}"
                                for x, v in (d.get("explicit") or {}).items()))
            p.append(f"<tr><td>{_e(a['kind'])}</td><td>{_e(k)}</td><td><code>{_e(a['location'])}</code></td></tr>")
        p.append("</table>")
    p.append(f"<h2>{_e(t['coverage'])}</h2><table>")
    for k, v in COVERAGE[lang]:
        p.append(f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>")
    p.append("</table>")
    refs = sorted({r for f in report["findings"] for r in f.get("refs", [])})
    if refs:
        p.append(f"<h2>{_e(t['refs'])}</h2><ul>" + "".join(f"<li>{_e(r)}</li>" for r in refs) + "</ul>")
    p.append("</main></body></html>")
    return "".join(p)


# --------------------------------------------------------------------------- CycloneDX CBOM

KEM_LEVEL = {"MLKEM512": ("kem", "512", 1), "MLKEM768": ("kem", "768", 3), "MLKEM1024": ("kem", "1024", 5),
             "X25519MLKEM768": ("kem", "768", 3), "SecP256r1MLKEM768": ("kem", "768", 3),
             "SecP384r1MLKEM1024": ("kem", "1024", 5), "X25519Kyber768Draft00": ("kem", "768", 3)}
CLASSICAL_SEC = {"x25519": 128, "secp256r1": 128, "secp384r1": 192, "secp521r1": 256, "x448": 224,
                 "ffdhe2048": 112, "ffdhe3072": 128, "ffdhe4096": 152}


def cbom(report: Dict) -> Dict:
    comps: "OrderedDict[str, Dict]" = OrderedDict()
    deps: Dict[str, List[str]] = {}

    def alg(name: str, primitive: str, param: Optional[str] = None, nistq: int = 0,
            classical: Optional[int] = None, funcs: Optional[List[str]] = None, curve: Optional[str] = None) -> str:
        ref = f"alg:{name}"
        if ref not in comps:
            ap = {"primitive": primitive, "nistQuantumSecurityLevel": nistq,
                  "cryptoFunctions": funcs or ["unknown"], "executionEnvironment": "unknown"}
            if param:
                ap["parameterSetIdentifier"] = param
            if classical is not None:
                ap["classicalSecurityLevel"] = classical
            if curve:
                ap["curve"] = curve
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                          "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap}}
        return ref

    def key_alg(d: Dict) -> str:
        kt = d.get("family") or d.get("key_type") or "unknown"
        if "ML-DSA" in kt or "SLH-DSA" in kt:
            return alg(kt, "signature", kt.split("-")[-1], 5 if "87" in kt else 3, None, ["sign", "verify"])
        if kt == "EC":
            return alg(f"ECDSA-{d.get('curve')}", "signature", None, 0,
                       {"P-256": 128, "P-384": 192, "P-521": 256}.get(d.get("curve")), ["sign", "verify"],
                       (d.get("curve") or "").lower().replace("p-", "secp") + "r1" if d.get("curve") else None)
        if kt.upper().startswith("RSA"):
            sz = d.get("key_size")
            return alg(f"RSA-{sz}", "signature", str(sz) if sz else None, 0,
                       {1024: 80, 2048: 112, 3072: 128, 4096: 152}.get(sz), ["sign", "verify"])
        return alg(kt, "signature", str(d.get("key_size")) if d.get("key_size") else None, 0, None,
                   ["sign", "verify"])

    for a in report["assets"]:
        d = a["details"]
        if a["kind"] == "tls-service" and not d.get("error"):
            ref = a["id"]
            group_refs = []
            for g in d.get("supported_groups", []):
                if g in KEM_LEVEL:
                    prim, param, lvl = KEM_LEVEL[g]
                    group_refs.append(alg(g, prim, param, lvl, None, ["encapsulate", "decapsulate"]))
                else:
                    group_refs.append(alg(g, "key-agree", None, 0, CLASSICAL_SEC.get(g), ["keygen"]))
            versions = d.get("versions", [])
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": a["location"],
                          "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                              "type": "tls", "version": (versions[-1].replace("TLSv", "") if versions else "unknown"),
                              "cipherSuites": [{"name": "TLS 1.3 key exchange groups", "algorithms": group_refs}]}},
                          "properties": [{"name": "sslq:versions", "value": ",".join(versions)},
                                         {"name": "sslq:preferred_group", "value": str(d.get("preferred_group"))}]}
            deps[ref] = group_refs + [f"cert:{h}" for h in d.get("certificate_chain", [])]
        elif a["kind"] == "ssh-service" and not d.get("error"):
            ref = a["id"]
            krefs = []
            for k in d.get("kex", []):
                if k.startswith(("mlkem", "sntrup")):
                    lvl = 5 if "1024" in k else 3 if "mlkem768" in k else 1
                    krefs.append(alg(k, "kem", None, lvl, None, ["encapsulate", "decapsulate"]))
                else:
                    krefs.append(alg(k, "key-agree", None, 0, None, ["keygen"]))
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": a["location"],
                          "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                              "type": "ssh", "version": "2.0",
                              "cipherSuites": [{"name": "kex", "algorithms": krefs}]}},
                          "properties": [{"name": "sslq:banner", "value": d.get("banner", "")}]}
            deps[ref] = krefs
        elif a["kind"] in ("certificate", "efi-cert", "firmware-cert"):
            ref = a["id"]
            pk = key_alg(d)
            sig = alg(d.get("sig_alg") or "unknown", "signature", None, 0, None, ["sign", "verify"])
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": d.get("subject") or ref,
                          "cryptoProperties": {"assetType": "certificate", "oid": None, "certificateProperties": {
                              "subjectName": d.get("subject_dn"), "issuerName": d.get("issuer_dn"),
                              "notValidBefore": d.get("not_before"), "notValidAfter": d.get("not_after"),
                              "signatureAlgorithmRef": sig, "subjectPublicKeyRef": pk,
                              "certificateFormat": "X.509", "certificateExtension": "crt"}},
                          "properties": [{"name": "sslq:location", "value": a["location"]},
                                         {"name": "sslq:kind", "value": a["kind"]},
                                         {"name": "sslq:sha256", "value": d.get("sha256", "")}]}
            comps[ref]["cryptoProperties"].pop("oid")
            deps[ref] = [pk, sig]
        elif a["kind"] in ("ssh-key", "private-key", "public-key"):
            ref = a["id"]
            pk = key_alg(d)
            mtype = "private-key" if (a["kind"] == "private-key" or d.get("private")) else "public-key"
            rp = {"type": mtype, "algorithmRef": pk, "format": "ssh" if a["kind"] == "ssh-key" else "PEM"}
            if d.get("key_size"):
                rp["size"] = d["key_size"]
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": a["location"],
                          "cryptoProperties": {"assetType": "related-crypto-material",
                                               "relatedCryptoMaterialProperties": rp}}
            deps[ref] = [pk]
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": report["meta"]["generated"],
                     "tools": {"components": [{"type": "application", "name": "sslq",
                                               "version": report["meta"]["version"]}]},
                     "properties": [{"name": "sslq:profile", "value": report["meta"]["profile"]}]},
        "components": list(comps.values()),
        "dependencies": [{"ref": k, "dependsOn": sorted(set(v) & set(comps))} for k, v in deps.items()],
    }
    return bom
