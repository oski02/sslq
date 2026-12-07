"""
Risk classification and recommended actions.

Sources the rules are derived from:
  * NIST IR 8547 (final): quantum-vulnerable public-key algorithms deprecated
    after 2030 and disallowed after 2035, at any key length.
  * NSA press release 2026-12-02 /"Immediate Actions to Push Toward
    Post-Quantum": inventory public-key, signature and firmware-validation
    dependencies; prioritise firmware signing and hardware roots of trust.
  * NSA CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware, AES-256,
    SHA-384/512 (profile "cnsa2").
  * Segu-Info "Preparación para la transición a la criptografía poscuántica"
    (Dec 2026) classification table and the Chrome / CA-B Forum dates it cites.
"""

import datetime
from typing import Dict, List

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

HORIZONS = {
    "now": {"es": "Inmediato (0-90 días)", "en": "Immediate (0-90 days)"},
    "2027-03-15": {"es": "Antes del 15/03/2027", "en": "Before 2027-03-15"},
    "plan-2030": {"es": "Planificar: completar antes de 2030", "en": "Plan: complete before 2030"},
    "plan-2035": {"es": "Transitorio: migrar antes de 2035", "en": "Transitional: migrate before 2035"},
    "monitor": {"es": "Mantener / monitorizar", "en": "Keep / monitor"},
}

REFS = {
    "IR8547": "NIST IR 8547 - Transition to Post-Quantum Cryptography Standards",
    "NSA2026": "NSA (2026-12-02) - NSA Advises Immediate Transition to Post-Quantum Cryptography",
    "CNSA2": "NSA CNSA 2.0 - Commercial National Security Algorithm Suite 2.0",
    "SP800-208": "NIST SP 800-208 - Stateful hash-based signatures (LMS/XMSS)",
    "FIPS203": "FIPS 203 ML-KEM / FIPS 204 ML-DSA / FIPS 205 SLH-DSA",
    "RFC8996": "RFC 8996 - Deprecating TLS 1.0 and TLS 1.1",
    "RFC7465": "RFC 7465 - Prohibiting RC4 Cipher Suites",
    "RFC9142": "RFC 9142 - Key Exchange Method Updates for SSH",
    "SEGUINFO": "Segu-Info (2026-12-04) - Preparación para la transición a la criptografía poscuántica",
    "OPENSSH": "OpenSSH release notes (10.6, 2026-10-06) - https://www.openssh.com/releasenotes.html",
    "SC081": "CA/Browser Forum Ballot SC-081v3 (TLS certificate validity reduction)",
}


def T(es: str, en: str) -> Dict[str, str]:
    return {"es": es, "en": en}


# ---------------------------------------------------------------------------
# Reusable action snippets
# ---------------------------------------------------------------------------

ACT_TLS_PQC = T(
    "Activar intercambio de claves híbrido ML-KEM. Requiere OpenSSL >= 3.5, BoringSSL o equivalente en el "
    "terminador TLS.\n"
    "  nginx:   ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
    "  Apache:  SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n"
    "  HAProxy: ssl-default-bind-curves X25519MLKEM768:X25519:P-256\n"
    "  CDN/WAF/balanceador/appliance: activar la opción PQC del fabricante o exigirla en la hoja de ruta.\n"
    "Mantener X25519 como fallback para clientes antiguos.",
    "Enable hybrid ML-KEM key exchange. Requires OpenSSL >= 3.5, BoringSSL or equivalent on the TLS terminator.\n"
    "  nginx:   ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
    "  Apache:  SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n"
    "  HAProxy: ssl-default-bind-curves X25519MLKEM768:X25519:P-256\n"
    "  CDN/WAF/load balancer/appliance: enable the vendor PQC option or require it on the roadmap.\n"
    "Keep X25519 as fallback for legacy clients.")

ACT_SSH_PQC = T(
    "Actualizar a OpenSSH >= 9.9 (mlkem768x25519-sha256; por defecto desde 10.0) y priorizarlo:\n"
    "  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
    "En equipos de red/appliances: solicitar al fabricante soporte de KEX poscuántico.",
    "Upgrade to OpenSSH >= 9.9 (mlkem768x25519-sha256; default since 10.0) and prefer it:\n"
    "  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
    "Network devices/appliances: request post-quantum KEX support from the vendor.")

ACT_SSH_MAC = T(
    "En sshd_config (o en un fichero de sshd_config.d), retirar los MAC débiles y con SHA-1:\n"
    "  MACs -hmac-md5*,hmac-ripemd*,*-96*,umac-64*,hmac-sha1*\n"
    "Validar con 'sshd -t', recargar el servicio y comprobar antes de cerrar la sesión actual.\n"
    "Los clientes muy antiguos pueden dejar de conectar.",
    "In sshd_config (or a sshd_config.d file), remove weak and SHA-1 MACs:\n"
    "  MACs -hmac-md5*,hmac-ripemd*,*-96*,umac-64*,hmac-sha1*\n"
    "Validate with 'sshd -t', reload the service and test before closing the current session.\n"
    "Very old clients may stop connecting.")

ACT_CERT_PLAN = T(
    "Registrar en el plan de migración: identificar propietario, vida útil de los datos que protege y "
    "dependencias (CA emisora, clientes, HSM). Preparar la sustitución por ML-DSA (FIPS 204) o esquemas "
    "híbridos cuando la CA/PKI y los clientes lo soporten; en web pública, seguir la adopción de Merkle Tree "
    "Certificates.",
    "Add to the migration plan: identify owner, lifetime of the protected data and dependencies (issuing CA, "
    "clients, HSM). Prepare replacement with ML-DSA (FIPS 204) or hybrid schemes once the CA/PKI and clients "
    "support it; for the public web, track Merkle Tree Certificates adoption.")

ACT_ROT = T(
    "Raíz de confianza de firmware con algoritmo clásico (prioridad NSA). Solicitar al fabricante su hoja de "
    "ruta de firma de firmware poscuántica (CNSA 2.0: LMS/XMSS según NIST SP 800-208, o ML-DSA-87), "
    "confirmar si las claves son actualizables en campo y planificar la sustitución del hardware que no lo "
    "permita. Exigir CNSA 2.0 en nuevas compras.",
    "Firmware root of trust uses a classical algorithm (NSA priority). Ask the vendor for its post-quantum "
    "firmware-signing roadmap (CNSA 2.0: LMS/XMSS per NIST SP 800-208, or ML-DSA-87), confirm whether keys "
    "are field-updatable and plan replacement of hardware that is not. Require CNSA 2.0 in new procurement.")


def F(rule, sev, horizon, title, detail, action, refs, deadline=None) -> Dict:
    return {"rule": rule, "severity": sev, "horizon": horizon, "deadline": deadline,
            "title": title, "detail": detail, "action": action, "refs": refs}


# ---------------------------------------------------------------------------
# Certificate / key rules
# ---------------------------------------------------------------------------

def _key_label(d: Dict) -> str:
    kt = d.get("family") or d.get("key_type") or "?"
    if d.get("curve"):
        return f"{kt} {d['curve']}"
    if d.get("key_size"):
        return f"{kt}-{d['key_size']}"
    return kt


def _is_pqc_key(d: Dict) -> bool:
    kt = (d.get("key_type") or "").upper().replace("_", "-")
    return any(x in kt for x in ("ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "ML-KEM", "MLKEM", "LMS", "XMSS"))


def key_rules(d: Dict, origin: str, profile: str, what_es: str, what_en: str) -> List[Dict]:
    out = []
    kt = (d.get("family") or d.get("key_type") or "").upper()
    size = d.get("key_size") or 0
    label = _key_label(d)
    firmware = origin in ("efi", "firmware")
    if _is_pqc_key(d):
        if profile == "cnsa2" and "87" not in kt and "SLH" not in kt and "LMS" not in kt and "XMSS" not in kt:
            out.append(F("CNSA2-SIG-LEVEL", "high", "plan-2030",
                         T(f"{what_es}: {label} no cumple CNSA 2.0", f"{what_en}: {label} is not CNSA 2.0"),
                         T("CNSA 2.0 exige ML-DSA-87 (o LMS/XMSS para firmware).",
                           "CNSA 2.0 requires ML-DSA-87 (or LMS/XMSS for firmware)."),
                         T("Reemitir con ML-DSA-87.", "Re-issue with ML-DSA-87."), ["CNSA2"]))
        else:
            out.append(F("KEY-PQC", "info", "monitor",
                         T(f"{what_es}: algoritmo poscuántico ({label})", f"{what_en}: post-quantum algorithm ({label})"),
                         T("Algoritmo estandarizado resistente a computación cuántica.",
                           "Standardised quantum-resistant algorithm."),
                         T("Mantener; preferir el nivel de seguridad más alto posible.",
                           "Keep; prefer the highest security level available."), ["FIPS203"]))
        return out
    if kt in ("DSA", "SSH-DSS") or d.get("key_type") == "ssh-dss":
        out.append(F("KEY-DSA", "critical", "now",
                     T(f"{what_es}: clave DSA", f"{what_en}: DSA key"),
                     T("DSA está retirado (FIPS 186-5) y es vulnerable a computación cuántica.",
                       "DSA is withdrawn (FIPS 186-5) and quantum-vulnerable."),
                     T("Sustituir inmediatamente (Ed25519/ECDSA P-384 como transición, o PQC).",
                       "Replace immediately (Ed25519/ECDSA P-384 as transition, or PQC)."), ["IR8547", "SEGUINFO"]))
        return out
    if kt.startswith("RSA") and size and size < 2048:
        out.append(F("KEY-RSA-WEAK", "critical", "now",
                     T(f"{what_es}: RSA de {size} bits", f"{what_en}: {size}-bit RSA"),
                     T("RSA < 2048 debe considerarse comprometido (RSA-1024 con ataques asistidos por IA en 2026).",
                       "RSA < 2048 must be considered compromised (AI-assisted RSA-1024 attacks in 2026)."),
                     T("Reemplazar de inmediato y revocar; no reutilizar la clave.",
                       "Replace immediately and revoke; do not reuse the key."), ["SEGUINFO", "IR8547"]))
        return out
    if kt == "EC" and size and size < 256:
        out.append(F("KEY-EC-WEAK", "critical", "now",
                     T(f"{what_es}: curva de {size} bits", f"{what_en}: {size}-bit curve"),
                     T("Curvas < 256 bits no ofrecen 128 bits de seguridad clásica.",
                       "Curves < 256 bits do not provide 128-bit classical security."),
                     T("Reemplazar de inmediato.", "Replace immediately."), ["IR8547"]))
        return out
    if firmware:
        out.append(F("FW-ROT-CLASSICAL", "high", "plan-2030",
                     T(f"{what_es}: {label} (vulnerable a computación cuántica)",
                       f"{what_en}: {label} (quantum-vulnerable)"),
                     T("La NSA prioriza firmas de firmware y raíces de confianza en hardware: suelen no ser "
                       "actualizables durante la vida útil del equipo.",
                       "NSA prioritises firmware signatures and hardware roots of trust: they are often not "
                       "updatable during the device lifetime."), ACT_ROT, ["NSA2026", "CNSA2", "SP800-208"]))
        return out
    if profile == "cnsa2":
        out.append(F("CNSA2-CLASSICAL-KEY", "high", "plan-2030",
                     T(f"{what_es}: {label} no cumple CNSA 2.0", f"{what_en}: {label} is not CNSA 2.0"),
                     T("CNSA 2.0 sustituye RSA/ECDSA por ML-DSA-87.", "CNSA 2.0 replaces RSA/ECDSA with ML-DSA-87."),
                     ACT_CERT_PLAN, ["CNSA2"]))
        return out
    if kt.startswith("RSA") and size == 2048:
        out.append(F("KEY-RSA-2048", "high", "now",
                     T(f"{what_es}: RSA-2048 (migrar cuanto antes)", f"{what_en}: RSA-2048 (migrate as soon as possible)"),
                     T("Vulnerable a computación cuántica: migrar cuanto antes. Límite de NIST IR 8547: obsoleto tras "
                       "2030 y prohibido tras 2035.",
                       "Quantum-vulnerable: migrate as soon as possible. NIST IR 8547 limit: deprecated after 2030 "
                       "and disallowed after 2035."), ACT_CERT_PLAN, ["NSA2026", "IR8547", "SEGUINFO"],
                     deadline="2030-12-31"))
        return out
    if (kt.startswith("RSA") and size >= 3072) or d.get("curve") in ("P-384", "P-521"):
        out.append(F("KEY-CLASSICAL-STRONG", "medium", "plan-2030",
                     T(f"{what_es}: {label} (transitorio)", f"{what_en}: {label} (transitional)"),
                     T("No resiste a Shor, pero es la opción clásica más robusta: migrar antes de 2030; "
                       "prohibido tras 2035.",
                       "Does not resist Shor, but it is the stronger classical option: migrate before 2030; "
                       "disallowed after 2035."), ACT_CERT_PLAN, ["IR8547"], deadline="2035-12-31"))
        return out
    out.append(F("KEY-CLASSICAL-TRANSITIONAL", "high", "now",
                 T(f"{what_es}: {label} (migrar cuanto antes)", f"{what_en}: {label} (migrate as soon as possible)"),
                 T("Más bits o ECC no resisten a Shor: solo compran tiempo frente al criptoanálisis clásico. "
                   "Migrar cuanto antes; prohibido tras 2035.",
                   "More bits or ECC do not resist Shor: they only buy time against classical cryptanalysis. "
                   "Migrate as soon as possible; disallowed after 2035."), ACT_CERT_PLAN, ["NSA2026", "IR8547", "SEGUINFO"],
                 deadline="2035-12-31"))
    return out


def cert_rules(d: Dict, ctx: Dict, profile: str) -> List[Dict]:
    out = []
    origin = ctx.get("origin", "file")
    pos = ctx.get("position", "unknown")
    names = {
        "network": ("Certificado", "Certificate"),
        "file": ("Certificado en disco", "Certificate on disk"),
        "efi": (f"Secure Boot {d.get('efi_var', '')}", f"Secure Boot {d.get('efi_var', '')}"),
        "firmware": ("Certificado embebido en firmware", "Certificate embedded in firmware"),
    }
    wes, wen = names.get(origin, names["file"])
    if pos != "unknown" and origin == "network":
        pes = {"leaf": "servidor", "intermediate": "intermedio", "root": "raíz"}[pos]
        wes, wen = f"{wes} {pes}", f"{wen} ({pos})"
    out.extend(key_rules(d, origin, profile, wes, wen))

    h = (d.get("sig_hash") or "").upper()
    if h in ("MD5", "SHA1", "MD2") and not d.get("self_signed"):
        out.append(F("CERT-SIG-WEAK", "critical", "now",
                     T(f"{wes}: firma con {h}", f"{wen}: {h} signature"),
                     T(f"Firmas {h} permiten colisiones prácticas (SHAttered/Flame).",
                       f"{h} signatures allow practical collisions (SHAttered/Flame)."),
                     T("Reemitir con SHA-256 o superior.", "Re-issue with SHA-256 or better."), ["SEGUINFO"]))

    days_left = d.get("days_left")
    if days_left is not None and days_left < 0:
        sev = "high" if origin in ("network", "file") else "medium"
        out.append(F("CERT-EXPIRED", sev, "now",
                     T(f"{wes} caducado ({d.get('subject')})", f"{wen} expired ({d.get('subject')})"),
                     T(f"Caducó el {d.get('not_after')}.", f"Expired on {d.get('not_after')}."),
                     T("Renovar o retirar. En Secure Boot, aplicar las actualizaciones de certificados del "
                       "fabricante/Microsoft antes de que fallen arranques o actualizaciones.",
                       "Renew or retire. For Secure Boot, apply vendor/Microsoft certificate updates before boot "
                       "or update failures occur."), ["NSA2026"]))
    elif days_left is not None and days_left < 14 and origin in ("network", "file"):
        out.append(F("CERT-EXPIRING", "medium", "now",
                     T(f"{wes} caduca en {days_left} días", f"{wen} expires in {days_left} days"),
                     T(f"Vence el {d.get('not_after')}.", f"Expires on {d.get('not_after')}."),
                     T("Renovar (aprovechar para revisar el algoritmo).", "Renew (review the algorithm while at it)."),
                     []))

    public = ctx.get("public_ca")  # True / False / None (unknown: no trust store)
    if origin == "network" and pos in ("intermediate", "root") and d.get("key_type") == "EC" \
            and d.get("curve") == "P-256" and public is not False:
        out.append(F("CERT-CA-P256", "high", "2027-03-15",
                     T(f"CA con clave ECDSA P-256 en la cadena ({d.get('subject')})",
                       f"CA with ECDSA P-256 key in the chain ({d.get('subject')})"),
                     T("Según Segu-Info (citando a Google), Chrome dejará de confiar desde el 15/03/2027 en CA "
                       "públicas con clave ECDSA P-256. No afecta a CA privadas instaladas localmente. Verificar el "
                       "anuncio vigente de Chrome.",
                       "Per Segu-Info (citing Google), Chrome will distrust public CAs with ECDSA P-256 keys from "
                       "2027-03-15. Locally installed private CAs are not affected. Verify Chrome's current notice."),
                     T("Si la CA es pública: pedir a la CA una cadena alternativa (RSA/P-384) y reemitir antes de la "
                       "fecha.", "If the CA is public: request an alternative chain (RSA/P-384) and re-issue before "
                       "the date."), ["SEGUINFO"], deadline="2027-03-15"))

    if origin == "network" and pos == "leaf" and not d.get("self_signed") and public is not False \
            and (d.get("validity_days") or 0) > 100:
        out.append(F("CERT-VALIDITY-LONG", "low", "2027-03-15",
                     T(f"Validez del certificado: {d.get('validity_days')} días",
                       f"Certificate validity: {d.get('validity_days')} days"),
                     T("Desde el 15/03/2027 los certificados TLS públicos tendrán un máximo de 100 días (47 en "
                       "2029). No aplica a PKI privada.",
                       "From 2027-03-15 public TLS certificates are capped at 100 days (47 in 2029). Does not "
                       "apply to private PKI."),
                     T("Automatizar la renovación (ACME) antes de la fecha; esa misma automatización es la base de "
                       "la agilidad criptográfica.", "Automate renewal (ACME) before the date; the same automation "
                       "is the basis of crypto-agility."), ["SC081", "SEGUINFO"], deadline="2027-03-15"))
    return out


# ---------------------------------------------------------------------------
# Service rules
# ---------------------------------------------------------------------------

WEAK_CAT_SEV = {"NULL": "critical", "EXPORT": "critical", "ANON": "critical", "RC4": "critical",
                "DES": "critical", "3DES": "high", "RSA_KEX": "high"}


def tls_rules(d: Dict, profile: str, exposure: str = "unknown") -> List[Dict]:
    out = []
    if not d.get("error") and exposure == "external" and d.get("public_ca") is False:
        out.append(F("TLS-CHAIN-NOT-PUBLIC", "medium", "now",
                     T("Servicio externo con cadena no pública (posible inspección TLS)",
                       "External service with a non-public chain (possible TLS interception)"),
                     T("La cadena no ancla en el almacén de confianza público. O el servicio usa una CA privada "
                       "expuesta a Internet, o hay un proxy/inspección TLS entre el escáner y el destino: en ese "
                       "caso los grupos y la cadena medidos son los del proxy, no los del servicio.",
                       "The chain does not anchor in the public trust store. Either the service uses a private CA "
                       "exposed to the Internet, or a TLS-inspecting proxy sits between scanner and target: then "
                       "the measured groups and chain belong to the proxy, not the service."),
                     T("Repetir el escaneo desde una red sin inspección TLS; si es el servicio, usar una CA "
                       "pública. Inventariar también el proxy: su TLS hacia fuera es parte de la exposición.",
                       "Re-scan from a network without TLS inspection; if it is the service, use a public CA. "
                       "Inventory the proxy too: its outbound TLS is part of the exposure."), ["NSA2026"]))
    if d.get("error"):
        return [F("SCAN-ERROR", "info", "monitor", T("No se pudo analizar TLS", "TLS could not be analysed"),
                  T(d["error"], d["error"]), T("Verificar conectividad/servicio.", "Check connectivity/service."), [])]
    versions = d.get("versions") or []
    if "SSLv3" in versions:
        out.append(F("TLS-SSLV3", "critical", "now", T("SSLv3 habilitado", "SSLv3 enabled"),
                     T("Protocolo roto (POODLE).", "Broken protocol (POODLE)."),
                     T("Deshabilitar SSLv3.", "Disable SSLv3."), ["RFC8996"]))
    old = [v for v in ("TLSv1.0", "TLSv1.1") if v in versions]
    if old:
        out.append(F("TLS-LEGACY", "high", "now", T(f"Protocolos obsoletos: {', '.join(old)}",
                                                     f"Obsolete protocols: {', '.join(old)}"),
                     T("TLS 1.0/1.1 están deprecados (RFC 8996).", "TLS 1.0/1.1 are deprecated (RFC 8996)."),
                     T("Permitir solo TLS 1.2 y 1.3.", "Allow only TLS 1.2 and 1.3."), ["RFC8996"]))
    for cat, suite in (d.get("weak_ciphers") or {}).items():
        if not suite:
            continue
        if cat == "RSA_KEX":
            out.append(F("TLS-RSA-KEX", "high", "now",
                         T("Intercambio de claves RSA estático (sin secreto perfecto hacia adelante)",
                           "Static RSA key exchange (no forward secrecy)"),
                         T(f"Suite aceptada {suite}. Si la clave del certificado se rompe (cuántica o clásica), se "
                           "descifra todo el tráfico grabado: máximo riesgo de 'cosechar ahora, descifrar después'.",
                           f"Accepted suite {suite}. If the certificate key is ever broken (quantum or classical) all "
                           "recorded traffic is decryptable: worst case of harvest-now-decrypt-later."),
                         T("Deshabilitar suites TLS_RSA_* y dejar solo (EC)DHE/TLS 1.3.",
                           "Disable TLS_RSA_* suites, keep only (EC)DHE/TLS 1.3."), ["NSA2026", "SEGUINFO"]))
        else:
            out.append(F(f"TLS-CIPHER-{cat}", WEAK_CAT_SEV[cat], "now",
                         T(f"Cifrado débil aceptado: {cat}", f"Weak cipher accepted: {cat}"),
                         T(f"Suite aceptada {suite}.", f"Accepted suite {suite}."),
                         T(f"Eliminar las suites {cat} de la configuración.", f"Remove {cat} suites from the "
                                                                            "configuration."),
                         ["RFC7465", "SEGUINFO"]))
    groups = d.get("supported_groups") or []
    pqc = [g for g in groups if "MLKEM" in g]
    if not d.get("tls13"):
        out.append(F("TLS-NO-TLS13", "high", "now", T("Sin TLS 1.3", "No TLS 1.3"),
                     T("Sin TLS 1.3 no es posible el intercambio de claves poscuántico.",
                       "Without TLS 1.3 post-quantum key exchange is impossible."),
                     T("Habilitar TLS 1.3 y después ML-KEM.\n" + ACT_TLS_PQC["es"],
                       "Enable TLS 1.3, then ML-KEM.\n" + ACT_TLS_PQC["en"]), ["NSA2026", "IR8547"]))
    elif not pqc:
        draft = "X25519Kyber768Draft00" in groups
        if draft:
            out.append(F("TLS-KEX-DRAFT", "medium", "now", T("Solo Kyber borrador (preestándar)",
                                                             "Only draft Kyber (pre-standard)"),
                         T("X25519Kyber768Draft00 está obsoleto; los clientes actuales usan X25519MLKEM768.",
                           "X25519Kyber768Draft00 is obsolete; current clients use X25519MLKEM768."),
                         ACT_TLS_PQC, ["FIPS203"]))
        else:
            out.append(F("TLS-KEX-CLASSICAL", "high", "now",
                         T("Intercambio de claves solo clásico (vulnerable a 'cosechar ahora, descifrar después')",
                           "Classical-only key exchange (harvest-now-decrypt-later exposure)"),
                         T(f"Grupos soportados: {', '.join(groups) or '-'}. El tráfico grabado hoy podrá descifrarse "
                           "con un ordenador cuántico. Es la exposición corregible hoy.",
                           f"Supported groups: {', '.join(groups) or '-'}. Traffic recorded today will be "
                           "decryptable by a quantum computer. This exposure is fixable today."),
                         ACT_TLS_PQC, ["NSA2026", "IR8547", "SEGUINFO"]))
    else:
        mixed = d.get("preferred_when_mixed")
        if mixed and "MLKEM" not in mixed:
            out.append(F("TLS-KEX-PQC-NOT-PREFERRED", "medium", "now",
                         T("ML-KEM soportado pero no preferido", "ML-KEM supported but not preferred"),
                         T(f"Con oferta mixta el servidor elige {mixed}.", f"With a mixed offer the server picks "
                                                                         f"{mixed}."),
                         T("Poner el grupo ML-KEM primero en la lista de grupos del servidor.",
                           "Put the ML-KEM group first in the server group list."), ["NSA2026"]))
        out.append(F("TLS-KEX-PQC", "info", "monitor",
                     T(f"Intercambio de claves poscuántico: {', '.join(pqc)}",
                       f"Post-quantum key exchange: {', '.join(pqc)}"),
                     T(f"Preferido: {d.get('preferred_group')}.", f"Preferred: {d.get('preferred_group')}."),
                     T("Mantener.", "Keep."), ["FIPS203"]))
        if profile == "cnsa2" and not any(g in ("MLKEM1024", "SecP384r1MLKEM1024") for g in pqc):
            out.append(F("CNSA2-KEX-LEVEL", "high", "plan-2030",
                         T("Nivel ML-KEM insuficiente para CNSA 2.0", "ML-KEM level insufficient for CNSA 2.0"),
                         T("CNSA 2.0 exige ML-KEM-1024; ML-KEM-768 no cumple.",
                           "CNSA 2.0 requires ML-KEM-1024; ML-KEM-768 does not comply."),
                         T("Habilitar MLKEM1024 (o SecP384r1MLKEM1024 si el contexto admite híbridos).",
                           "Enable MLKEM1024 (or SecP384r1MLKEM1024 where hybrids are accepted)."), ["CNSA2"]))
    if profile == "cnsa2" and not pqc and d.get("tls13"):
        out.append(F("CNSA2-KEX-LEVEL", "high", "plan-2030",
                     T("Sin ML-KEM-1024 (CNSA 2.0)", "No ML-KEM-1024 (CNSA 2.0)"),
                     T("CNSA 2.0 exige ML-KEM-1024.", "CNSA 2.0 requires ML-KEM-1024."),
                     T("Habilitar MLKEM1024.", "Enable MLKEM1024."), ["CNSA2"]))
    return out


def ssh_rules(d: Dict, profile: str, from_config: bool = False) -> List[Dict]:
    out = []
    if d.get("error"):
        return [F("SCAN-ERROR", "info", "monitor", T("No se pudo analizar SSH", "SSH could not be analysed"),
                  T(d["error"], d["error"]), T("Verificar conectividad/servicio.", "Check connectivity/service."), [])]
    a = d.get("analysis") or {}
    src_es, src_en = ("La configuración fuerza", "The configuration forces") if from_config else \
        ("El servidor ofrece", "The server offers")
    explicit_kex = (d.get("explicit") or {}).get("kex") if from_config else True
    if explicit_kex and not a.get("pqc_kex"):
        out.append(F("SSH-KEX-CLASSICAL", "high", "now",
                     T("SSH sin intercambio de claves poscuántico", "SSH without post-quantum key exchange"),
                     T(f"{src_es} solo KEX clásicos: sesiones SSH grabadas descifrables a futuro.",
                       f"{src_en} only classical KEX: recorded SSH sessions decryptable in the future."),
                     ACT_SSH_PQC, ["NSA2026", "IR8547"]))
    elif a.get("pqc_kex"):
        out.append(F("SSH-KEX-PQC", "info", "monitor",
                     T(f"SSH con KEX poscuántico: {', '.join(a['pqc_kex'])}",
                       f"SSH with post-quantum KEX: {', '.join(a['pqc_kex'])}"),
                     T("Correcto.", "Good."),
                     T("Preferir mlkem768x25519-sha256 (FIPS 203) sobre sntrup761.",
                       "Prefer mlkem768x25519-sha256 (FIPS 203) over sntrup761."), ["FIPS203"]))
    if a.get("pqc_kex") and not any(k.startswith("mlkem") for k in a["pqc_kex"]):
        out.append(F("SSH-KEX-NOT-MLKEM", "low", "plan-2030",
                     T("SSH poscuántico sin ML-KEM (FIPS 203)", "Post-quantum SSH without ML-KEM (FIPS 203)"),
                     T(f"{', '.join(a['pqc_kex'])}: híbrido poscuántico, pero no es el estándar de NIST.",
                       f"{', '.join(a['pqc_kex'])}: post-quantum hybrid, but not the NIST standard."),
                     ACT_SSH_PQC, ["FIPS203"]))
    if profile == "cnsa2" and not a.get("mlkem1024_kex"):
        out.append(F("CNSA2-SSH-KEX", "high", "plan-2030",
                     T("SSH sin ML-KEM-1024 (CNSA 2.0)", "SSH without ML-KEM-1024 (CNSA 2.0)"),
                     T("CNSA 2.0 exige ML-KEM-1024.", "CNSA 2.0 requires ML-KEM-1024."),
                     T("Usar mlkem1024nistp384-sha384 donde la implementación lo soporte; exigirlo al fabricante.",
                       "Use mlkem1024nistp384-sha384 where supported; require it from the vendor."), ["CNSA2"]))
    if a.get("weak_kex"):
        sev = "critical" if any("group1" in k for k in a["weak_kex"]) else "high"
        out.append(F("SSH-KEX-WEAK", sev, "now", T("KEX SSH débiles", "Weak SSH KEX"),
                     T(", ".join(a["weak_kex"]), ", ".join(a["weak_kex"])),
                     T("Eliminar KEX con SHA-1 o grupo de 1024 bits.", "Remove SHA-1 / 1024-bit group KEX."),
                     ["RFC9142"]))
    for hk in a.get("weak_hostkey") or []:
        sev = "critical" if hk == "ssh-dss" else "high"
        out.append(F("SSH-HOSTKEY-WEAK", sev, "now", T(f"Algoritmo de host key débil: {hk}",
                                                       f"Weak host key algorithm: {hk}"),
                     T("ssh-dss (DSA) o ssh-rsa (firma RSA con SHA-1).", "ssh-dss (DSA) or ssh-rsa (RSA/SHA-1 "
                                                                           "signature)."),
                     T("Usar rsa-sha2-512/256 o ssh-ed25519 y retirar ssh-dss/ssh-rsa.",
                       "Use rsa-sha2-512/256 or ssh-ed25519; remove ssh-dss/ssh-rsa."), ["RFC9142"]))
    if a.get("weak_ciphers"):
        out.append(F("SSH-CIPHER-WEAK", "high", "now", T("Cifrados SSH débiles", "Weak SSH ciphers"),
                     T(", ".join(a["weak_ciphers"]), ", ".join(a["weak_ciphers"])),
                     T("Usar chacha20-poly1305, aes256-gcm o aes-ctr.", "Use chacha20-poly1305, aes256-gcm or "
                                                                          "aes-ctr."), []))
    if a.get("weak_macs"):
        out.append(F("SSH-MAC-WEAK", "medium", "now", T("MAC SSH débiles", "Weak SSH MACs"),
                     T(", ".join(a["weak_macs"]), ", ".join(a["weak_macs"])),
                     ACT_SSH_MAC, []))
    if a.get("sha1_macs"):
        out.append(F("SSH-MAC-SHA1", "low", "plan-2030", T("MAC SSH con SHA-1", "SSH MACs using SHA-1"),
                     T(", ".join(a["sha1_macs"]), ", ".join(a["sha1_macs"])),
                     ACT_SSH_MAC, []))
    if not from_config and d.get("hostkey"):
        # Read from the raw list, so reports saved by earlier versions are classified correctly on --merge.
        pq = [h for h in d["hostkey"] if h.startswith("ssh-mldsa44-ed25519")]
        classical = [h for h in d["hostkey"] if h not in pq]
        if pq:
            out.append(F("SSH-HOSTKEY-PQC", "info", "monitor",
                         T(f"Clave de host SSH poscuántica: {', '.join(pq)}",
                           f"Post-quantum SSH host key: {', '.join(pq)}"),
                         T("Firma híbrida ML-DSA-44 + Ed25519.", "Hybrid ML-DSA-44 + Ed25519 signature."),
                         T("Mantener.", "Keep."), ["OPENSSH", "FIPS203"]))
        if classical:
            # The RSA modulus size is not visible in KEXINIT, so rsa-sha2-* stays high.
            strong = all(h.startswith(("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")) for h in classical)
            out.append(F("SSH-HOSTKEY-CLASSICAL", "medium" if strong else "high", "plan-2030" if strong else "now",
                         T("Claves de host SSH clásicas", "Classical SSH host keys"),
                         T(f"{', '.join(classical)}. Vulnerables a computación cuántica; el riesgo es de "
                           "suplantación futura, no retroactivo.",
                           f"{', '.join(classical)}. Quantum-vulnerable; the risk is future impersonation, not "
                           "retroactive."),
                         T("Actualizar a OpenSSH >= 10.6 (o paquete equivalente del fabricante), generar una clave "
                           "de host ssh-mldsa44-ed25519 y ofrecerla en HostKey / HostKeyAlgorithms.\n"
                           "Retirar las clásicas cuando todos los clientes la admitan.",
                           "Upgrade to OpenSSH >= 10.6 (or the vendor's equivalent package), generate an "
                           "ssh-mldsa44-ed25519 host key and offer it via HostKey / HostKeyAlgorithms.\n"
                           "Remove the classical ones once every client supports it."),
                         ["OPENSSH", "NSA2026", "IR8547"]))
    return out


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

def evaluate(asset: Dict, profile: str = "nist") -> List[Dict]:
    k = asset["kind"]
    d = asset.get("details", {})
    ctx = asset.get("context", {})
    if k == "tls-service":
        return tls_rules(d, profile, asset.get("exposure", "unknown"))
    if k == "ssh-service":
        return ssh_rules(d, profile)
    if k == "ssh-config":
        return ssh_rules(d, profile, from_config=True)
    if k == "certificate":
        return cert_rules(d, dict(ctx, origin=ctx.get("origin", "file")), profile)
    if k == "efi-cert":
        return cert_rules(d, {"origin": "efi"}, profile)
    if k == "firmware-cert":
        return cert_rules(d, {"origin": "firmware"}, profile)
    if k in ("private-key", "public-key"):
        if d.get("key_size") is None and (d.get("key_type") or "").startswith("unknown"):
            return [F("KEY-UNKNOWN", "info", "monitor", T("Clave privada cifrada (algoritmo no visible)",
                                                         "Encrypted private key (algorithm not visible)"),
                      T("El algoritmo se deduce del certificado asociado.", "Algorithm is inferred from the "
                                                                            "associated certificate."),
                      T("Correlacionar con su certificado.", "Correlate with its certificate."), [])]
        return key_rules(d, "file", profile, "Clave en disco", "Key on disk")
    if k == "ssh-key":
        role = ("Clave SSH autorizada", "Authorized SSH key") if d.get("authorized") else \
            ("Clave SSH", "SSH key")
        return key_rules(d, "file", profile, *role)
    if k == "secure-boot-state":
        if d.get("readable") and not d.get("enabled"):
            return [F("SB-DISABLED", "high", "now", T("Secure Boot deshabilitado", "Secure Boot disabled"),
                      T("No se valida la firma del cargador de arranque.", "Boot loader signature is not validated."),
                      T("Habilitar Secure Boot.", "Enable Secure Boot."), ["NSA2026"])]
        return []
    if k == "firmware-image":
        return [F("FW-NO-X509", "info", "monitor",
                  T("Imagen de firmware sin certificados X.509 detectables",
                    "Firmware image without detectable X.509 certificates"),
                  T("La validación puede usar claves en bruto, hashes o un formato propietario.",
                    "Validation may use raw keys, hashes or a proprietary format."),
                  T("Solicitar al fabricante el algoritmo de firma del firmware y su hoja de ruta PQC.",
                    "Ask the vendor for the firmware signing algorithm and its PQC roadmap."), ["NSA2026"])]
    return []


RULE_TITLES = {
    "KEY-PQC": T("Algoritmos poscuanticos en uso", "Post-quantum algorithms in use"),
    "KEY-DSA": T("Claves DSA", "DSA keys"),
    "KEY-RSA-WEAK": T("Claves RSA menores de 2048 bits (comprometidas)", "RSA keys below 2048 bits (compromised)"),
    "KEY-EC-WEAK": T("Curvas elípticas menores de 256 bits", "Elliptic curves below 256 bits"),
    "KEY-RSA-2048": T("RSA-2048: migrar cuanto antes", "RSA-2048: migrate as soon as possible"),
    "KEY-CLASSICAL-TRANSITIONAL": T("ECC de 256 bits, EdDSA y otras claves clásicas: migrar cuanto antes",
                                    "256-bit ECC, EdDSA and other classical keys: migrate as soon as possible"),
    "KEY-CLASSICAL-STRONG": T("RSA >= 3072 / P-384 / P-521: migrar antes de 2030",
                              "RSA >= 3072 / P-384 / P-521: migrate before 2030"),
    "KEY-UNKNOWN": T("Claves privadas cifradas (algoritmo no visible)", "Encrypted private keys (algorithm hidden)"),
    "FW-ROT-CLASSICAL": T("Raíces de confianza de firmware / Secure Boot con algoritmo clásico",
                          "Firmware / Secure Boot roots of trust with classical algorithms"),
    "FW-NO-X509": T("Firmware sin certificados X.509 detectables", "Firmware without detectable X.509 certificates"),
    "SB-DISABLED": T("Secure Boot deshabilitado", "Secure Boot disabled"),
    "CNSA2-SIG-LEVEL": T("Firma PQC por debajo de CNSA 2.0", "PQC signature below CNSA 2.0"),
    "CNSA2-CLASSICAL-KEY": T("Claves clásicas (no CNSA 2.0)", "Classical keys (not CNSA 2.0)"),
    "CNSA2-KEX-LEVEL": T("TLS sin ML-KEM-1024 (CNSA 2.0)", "TLS without ML-KEM-1024 (CNSA 2.0)"),
    "CNSA2-SSH-KEX": T("SSH sin ML-KEM-1024 (CNSA 2.0)", "SSH without ML-KEM-1024 (CNSA 2.0)"),
    "CERT-SIG-WEAK": T("Certificados firmados con MD5/SHA-1", "Certificates signed with MD5/SHA-1"),
    "CERT-EXPIRED": T("Certificados caducados", "Expired certificates"),
    "CERT-EXPIRING": T("Certificados que caducan en menos de 14 días", "Certificates expiring within 14 days"),
    "CERT-CA-P256": T("CA con clave ECDSA P-256 en cadenas públicas (Chrome, 15/03/2027)",
                      "CA with ECDSA P-256 key in public chains (Chrome, 2027-03-15)"),
    "CERT-VALIDITY-LONG": T("Certificados públicos con validez > 100 días", "Public certificates valid > 100 days"),
    "TLS-SSLV3": T("SSLv3 habilitado", "SSLv3 enabled"),
    "TLS-LEGACY": T("TLS 1.0/1.1 habilitados", "TLS 1.0/1.1 enabled"),
    "TLS-RSA-KEX": T("Intercambio de claves RSA estático (sin secreto hacia adelante)",
                     "Static RSA key exchange (no forward secrecy)"),
    "TLS-NO-TLS13": T("Servicios sin TLS 1.3", "Services without TLS 1.3"),
    "TLS-KEX-DRAFT": T("Kyber preestándar (borrador)", "Pre-standard draft Kyber"),
    "TLS-KEX-CLASSICAL": T("TLS sin intercambio de claves poscuántico ('cosechar ahora, descifrar después')",
                           "TLS without post-quantum key exchange (harvest-now-decrypt-later)"),
    "TLS-KEX-PQC-NOT-PREFERRED": T("ML-KEM soportado pero no preferido", "ML-KEM supported but not preferred"),
    "TLS-KEX-PQC": T("TLS con intercambio de claves poscuántico", "TLS with post-quantum key exchange"),
    "SSH-KEX-CLASSICAL": T("SSH sin intercambio de claves poscuántico", "SSH without post-quantum key exchange"),
    "SSH-KEX-PQC": T("SSH con intercambio de claves poscuántico", "SSH with post-quantum key exchange"),
    "SSH-KEX-WEAK": T("KEX SSH débiles (SHA-1 / grupo 1024)", "Weak SSH KEX (SHA-1 / 1024-bit group)"),
    "SSH-HOSTKEY-WEAK": T("Algoritmos de host key SSH débiles", "Weak SSH host key algorithms"),
    "SSH-CIPHER-WEAK": T("Cifrados SSH débiles", "Weak SSH ciphers"),
    "SSH-MAC-WEAK": T("MAC SSH débiles", "Weak SSH MACs"),
    "SSH-KEX-NOT-MLKEM": T("SSH poscuántico sin ML-KEM (FIPS 203)", "Post-quantum SSH without ML-KEM (FIPS 203)"),
    "SSH-MAC-SHA1": T("MAC SSH con SHA-1", "SSH MACs using SHA-1"),
    "SSH-HOSTKEY-PQC": T("Claves de host SSH poscuánticas", "Post-quantum SSH host keys"),
    "SSH-HOSTKEY-CLASSICAL": T("Claves de host SSH clásicas", "Classical SSH host keys"),
    "TLS-CHAIN-NOT-PUBLIC": T("Servicios externos con cadena no pública (CA privada o inspección TLS)",
                              "External services with non-public chains (private CA or TLS interception)"),
    "SCAN-ERROR": T("Objetivos no analizables", "Targets that could not be analysed"),
}


def rule_title(rule: str, lang: str) -> str:
    if rule.startswith("TLS-CIPHER-"):
        cat = rule.split("-", 2)[2]
        return {"es": f"Suites de cifrado débiles: {cat}", "en": f"Weak cipher suites: {cat}"}[lang]
    t = RULE_TITLES.get(rule)
    return t[lang] if t else rule


def localise(f: Dict, lang: str) -> Dict:
    out = dict(f)
    out["group_title"] = rule_title(f["rule"], lang)
    for key in ("title", "detail", "action"):
        if isinstance(out.get(key), dict):
            out[key] = out[key].get(lang) or out[key].get("en")
    out["horizon_label"] = HORIZONS[out["horizon"]][lang]
    out["refs"] = [REFS.get(r, r) for r in out.get("refs", [])]
    return out


def today() -> str:
    return datetime.date.today().isoformat()
