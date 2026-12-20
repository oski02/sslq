<p align="center">
  <img src="assets/banner.svg" alt="sslq - Post-Quantum Cryptography Scanner and Inventory" width="100%">
</p>

<h1 align="center">sslq - Post-Quantum Cryptography Scanner &amp; Inventory</h1>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.8+-blue.svg" alt="Python 3.8+"></a>
  <img src="https://img.shields.io/badge/version-2.0.0-informational" alt="Version 2.0.0">
  <img src="https://img.shields.io/badge/output-CycloneDX%201.6%20CBOM-informational" alt="CycloneDX CBOM">
  <img src="https://img.shields.io/badge/profiles-NIST%20IR%208547%20%7C%20CNSA%202.0-orange" alt="Profiles">
  <img src="https://img.shields.io/badge/aligned%20with-NSA%20PQC%20guidance%20(Dec%202026)-blueviolet" alt="Aligned with NSA PQC guidance">
</p>

<p align="center"><b>Built around the NSA's December 2026 post-quantum guidance: it produces the cryptographic
inventory the NSA asks for and turns it into a prioritised transition plan.</b></p>

**sslq** is a post-quantum cryptography scanner and inventory tool. It is built around the NSA's
press release of 2 December 2026 (*"NSA Advises Immediate Transition to Post-Quantum Cryptography"*)
and its recommended steps:

| NSA step | What sslq does |
|---|---|
| **1. Inventory cryptographic dependencies**: public-key algorithms, digital signatures, firmware-validation mechanisms | Scans TLS/STARTTLS/SSH services, certificates and keys on hosts, Secure Boot PK/KEK/db and firmware images; exports a CycloneDX CBOM |
| **2. Assess risk** | Classifies every finding against NIST IR 8547 (or CNSA 2.0) with severity and deadline |
| **3. Prioritise and implement**, starting with firmware signing and hardware roots of trust | Groups findings by horizon with concrete remediation steps; firmware roots of trust are flagged HIGH |
| **Track and report vulnerable systems** | Baseline comparison between runs, consolidated reports per source, exit codes for CI |

sslq helps an organisation **carry out and document** what the NSA asks for. It is not a
certification: the parts of the guidance that are processes (CNSA 2.0 in procurement, vendor PQC
readiness) or that cannot be scanned (code, HSMs, VPN tunnels) are listed in every report as
pending tasks, see [Coverage and limits](#coverage-and-limits).

> **En español:** sslq es un escáner e inventario de criptografía poscuántica basado en el aviso de la
> NSA del 2/12/2026. Hace el inventario que pide la NSA (clave pública, firmas y validación de
> firmware) en servicios TLS/SSH, servidores, Secure Boot y firmware, lo clasifica según NIST IR 8547
> o CNSA 2.0 y genera un plan de acciones priorizado (inmediato, antes del 15/03/2027, antes de 2030,
> antes de 2035). Ayuda a cumplir y documentar los pasos de la NSA; no es una certificación. Los informes salen en
> español por defecto (`--lang en` para inglés). Sirve tanto desde fuera como desde dentro de la
> organización y consolida todo en un único informe.

<p align="center">
  <img src="assets/console.png" alt="sslq console output" width="90%">
</p>

---

## Contents

- [Quick start](#quick-start)
- [What it inventories](#what-it-inventories)
- [Classification](#classification)
- [Outputs](#outputs)
- [Usage](#usage)
- [Internal and external use](#internal-and-external-use)
- [How the TLS probe works](#how-the-tls-probe-works)
- [CI and continuous tracking](#ci-and-continuous-tracking)
- [Rule reference](#rule-reference)
- [Coverage and limits](#coverage-and-limits)
- [Upgrading from 1.x](#upgrading-from-1x)
- [Development](#development)
- [References](#references)

## Quick start

```bash
git clone https://github.com/oski02/sslq && cd sslq
pip install -r requirements.txt          # only dependency: cryptography >= 42

python3 sslq.py -u https://example.com -u ssh://bastion.example.com
python3 sslq.py -f urls_example.txt --html report.html --cbom cbom.json -j scan.json
```

Python 3.8+ on Linux, macOS or Windows. The network prober does **not** need OpenSSL 3.5 on the
scanning machine. `certifi` is used if installed to decide which CAs are public.

## What it inventories

| Layer | How | What you get |
|---|---|---|
| **TLS services** (HTTPS, any port) | Own TLS 1.3 prober (see [below](#how-the-tls-probe-works)) | Supported and preferred groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, draft Kyber, classical), protocol versions, weak suite categories (NULL/EXPORT/ANON/RC4/DES/3DES/static RSA), full certificate chain |
| **STARTTLS services** | SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL | Same as above |
| **SSH** | Server's cleartext `SSH_MSG_KEXINIT` | KEX (`mlkem768x25519-sha256`, `sntrup761x25519`, legacy SHA-1), host key, cipher and MAC algorithms |
| **Hosts** (`--host`) | Walks config and key directories | Certificates, private/public keys (metadata only, never key material), OpenSSH keys (public half read even when encrypted), `authorized_keys`, `sshd_config` |
| **Secure Boot** (`--efi`, `--esl`) | Parses `EFI_SIGNATURE_LIST` from efivarfs or exported `.esl` files | PK / KEK / db certificates (the hardware root of trust) |
| **Firmware images** (`--firmware`) | Carves DER/PEM X.509 certificates | Signing certificates embedded in BIOS/BMC/device images |
| **Windows** | `collectors/windows_inventory.ps1` (read-only) | Certificate stores, Secure Boot PK/KEK/db, OpenSSH keys, Schannel curves/suites, HTTP.sys bindings |

Network targets come from `-u`, a file (`-f`) or an **nmap `-sV` XML** report (`--nmap`).

## Classification

Each finding has a severity, a horizon and an action:

| Severity | Examples | Horizon |
|---|---|---|
| CRITICAL | RSA < 2048, DSA, MD5/SHA-1 signatures, SSLv3, NULL/EXPORT/RC4/anon suites, `ssh-dss`, `diffie-hellman-group1-sha1` | Immediate |
| HIGH | **Classical-only key exchange on TLS/SSH** (harvest-now-decrypt-later, fixable today), no TLS 1.3, static RSA key exchange, TLS 1.0/1.1, expired certificates, **classical firmware / Secure Boot roots of trust** (NSA priority), public CA with ECDSA P-256 in the chain (Chrome, 2027-03-15), **RSA < 3072, 256-bit ECC, EdDSA** and classical SSH host keys (quantum-vulnerable) | Immediate / dated |
| MEDIUM | RSA >= 3072, P-384, P-521, ML-KEM supported but not preferred, certificates expiring in < 14 days, external service with a non-public chain | Plan before 2030 / immediate |
| LOW | Public certificates valid > 100 days | Before 2035 / 2027-03-15 |
| INFO | ML-KEM / ML-DSA / SLH-DSA in use | Keep |

Severity is sslq's own judgement, not an official NSA or NIST rating.

`--profile cnsa2` applies NSA CNSA 2.0 instead: ML-KEM-1024 for key establishment, ML-DSA-87 for
signatures, LMS/XMSS for firmware. `X25519MLKEM768` is fine for the public web but **does not meet
CNSA 2.0**.

Every action includes concrete steps (nginx, Apache, HAProxy, OpenSSH snippets, vendor questions for
appliances and firmware) and the reference it is based on.

## Outputs

* **Console** summary grouped by horizon (`-v` adds locations, finding details such as the affected algorithms, and remediation commands)
* **HTML / Markdown** report structured on the three NSA steps: inventory, assess risk, prioritise and implement
* **JSON** with every asset and finding (`-j`)
* **CycloneDX 1.6 CBOM** (`--cbom`), validated against the official schema, to merge with software CBOMs from other tools
* **Baseline diff** (`--baseline previous.json`): new, resolved and *unverified* findings (an unreachable asset is never reported as fixed)
* **Exit code** `2` with `--fail-on high` (or `critical`, `medium`, `low`) for CI and monitoring

### Example report

Fictitious company ACME: internal network scan + one server (files, `sshd_config`, Secure Boot and
BMC firmware), consolidated with `--merge`. All names and keys are test material. Full files
(HTML in Spanish and English, Markdown, JSON, CBOM) are in [`examples/`](examples/).

**Summary, sources and action plan**

<p align="center">
  <img src="assets/example-report-plan.png" alt="Example report: summary, scan sources and action plan" width="90%">
</p>

**Inventory**

<p align="center">
  <img src="assets/example-report-inventory.png" alt="Example report: network services, certificates, firmware and keys" width="90%">
</p>

## Usage

```bash
# Web, mail and SSH
python3 sslq.py -u https://example.com -u smtp://mail.example.com:587 -u ssh://bastion.example.com

# From an nmap service scan
nmap -sV -p 22,25,443,465,587,636,993,995,8443 10.0.0.0/24 -oX nmap.xml
python3 sslq.py --nmap nmap.xml --threads 30 --html report.html --cbom cbom.json -j scan.json

# Linux server: files, sshd_config and Secure Boot keys
sudo python3 sslq.py --host --efi --html host.html

# Windows server (collect, then analyse anywhere)
powershell -ExecutionPolicy Bypass -File collectors\windows_inventory.ps1 -OutDir C:\sslq_inv
python3 sslq.py --host --path ./sslq_inv --esl ./sslq_inv/efi/PK.esl ./sslq_inv/efi/KEK.esl ./sslq_inv/efi/db.esl

# Firmware images received from vendors
python3 sslq.py --firmware bios.bin --firmware bmc.bin

# CNSA 2.0, English report, fail the pipeline on HIGH or worse
python3 sslq.py -f targets.txt --profile cnsa2 --lang en --fail-on high
```

Target syntax:

| Target | Meaning |
|---|---|
| `https://host`, `host`, `host:8443` | TLS (443 by default) |
| `smtp://host:587`, `imap://host`, `pop3://`, `ftp://`, `ldap://`, `postgres://` | STARTTLS |
| `host:25`, `:587`, `:143`, `:110`, `:21`, `:389`, `:5432` | STARTTLS chosen automatically |
| `smtps://`, `imaps://`, `pop3s://`, `ldaps://`, `ftps://` | TLS on the implicit port |
| `ssh://host`, `host:22` | SSH |

Run `python3 sslq.py --help` for every option.

## Internal and external use

The same scanner works from outside the perimeter, inside the network and on each host. Every asset
carries an **exposure** (`external`, `internal`, `host`) and a **source** label, so one consolidated
report shows where each risk lives.

* `--scope auto` (default) classifies network targets by resolved IP (RFC 1918, loopback, link-local,
  CGNAT = internal). Force it with `--scope internal|external`.
* Each chain is checked against a public trust store (certifi / OS store, or `--trust-bundle`).
  Rules that only apply to public PKI (Chrome P-256 CA distrust, 100-day validity) are skipped for
  private/internal CAs.
* An external service whose chain is not public raises `TLS-CHAIN-NOT-PUBLIC`: either a private CA
  exposed to the Internet, or a TLS-inspecting proxy between scanner and target (results then
  describe the proxy, not the service). Scan the perimeter from a network without TLS inspection.

```bash
python3 sslq.py -f public.txt   --scope external --label perimetro   -j ext.json
python3 sslq.py --nmap int.xml  --scope internal --label red-interna -j int.json
sudo python3 sslq.py --host --efi --label srv-web01 -j web01.json
python3 sslq.py --merge ext.json int.json web01.json --html empresa.html --cbom empresa.cdx.json -j empresa.json
```

Comparing both views is useful in itself: a CDN that offers ML-KEM to the Internet while talking
classical TLS (or static RSA) to the origin leaves the internal leg exposed.

To run `--host` at scale without installing agents: push and run it with Ansible/SSH on Linux, and
distribute the PowerShell collector with GPO, Intune or SCCM on Windows; then `--merge` the results.

Each TLS target costs about 30 short connections (one per group, two preference checks, four
version probes, seven cipher-category probes and the chain). Coordinate with the SOC/IPS, whitelist the scanner and tune `--threads`.

## How the TLS probe works

Most scanners ask the local TLS library to connect and report the negotiated group, so they miss
ML-KEM whenever the scanner's OpenSSL is older than 3.5. sslq writes its own ClientHello instead:

1. It offers **one group** in `supported_groups` and an **empty `key_share`**.
2. A TLS 1.3 server that supports that group must answer with a **HelloRetryRequest** naming it
   (RFC 8446, 4.1.4); otherwise it sends an alert. No key material is generated.
3. Repeating this for each group gives the full list; one more hello with all groups gives the
   server preference, and a mixed offer shows whether ML-KEM wins against X25519.

Protocol versions and weak cipher categories are probed the same way, reading only the ServerHello.
The certificate chain is fetched with the standard library (verification off).

## CI and continuous tracking

```yaml
# .github/workflows/pqc-inventory.yml
name: PQC inventory
on:
  schedule: [{ cron: "17 6 * * 1" }]   # weekly
  workflow_dispatch:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install -r requirements.txt
      - run: python3 sslq.py -f targets.txt --scope external --label perimetro
               -j scan.json --html report.html --cbom cbom.json --fail-on high
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: pqc-inventory, path: "scan.json\nreport.html\ncbom.json" }
```

Keep each run's JSON and pass the previous one with `--baseline` to report what is new, what was
fixed and what could not be verified.

## Rule reference

| Rule | Severity | Meaning |
|---|---|---|
| `TLS-KEX-CLASSICAL` | HIGH | TLS 1.3 without any ML-KEM group (harvest-now-decrypt-later) |
| `TLS-KEX-PQC-NOT-PREFERRED` | MEDIUM | ML-KEM supported, but the server picks a classical group in a mixed offer |
| `TLS-KEX-DRAFT` | MEDIUM | Only the obsolete `X25519Kyber768Draft00` code point |
| `TLS-KEX-PQC` | INFO | ML-KEM key exchange in use |
| `TLS-NO-TLS13` | HIGH | No TLS 1.3, so no post-quantum key exchange is possible |
| `TLS-SSLV3` / `TLS-LEGACY` | CRITICAL / HIGH | SSLv3 / TLS 1.0-1.1 enabled |
| `TLS-RSA-KEX` | HIGH | Static RSA key exchange (no forward secrecy) |
| `TLS-CIPHER-{NULL,EXPORT,ANON,RC4,DES,3DES}` | CRITICAL / HIGH | Weak cipher suites accepted |
| `TLS-CHAIN-NOT-PUBLIC` | MEDIUM | External service with a non-public chain (private CA or TLS interception) |
| `SSH-KEX-CLASSICAL` / `SSH-KEX-PQC` | HIGH / INFO | SSH without / with post-quantum KEX |
| `SSH-KEX-WEAK`, `SSH-HOSTKEY-WEAK`, `SSH-CIPHER-WEAK`, `SSH-MAC-WEAK` | CRITICAL-MEDIUM | Legacy SSH algorithms |
| `SSH-KEX-NOT-MLKEM` | LOW | Post-quantum SSH KEX offered, but no ML-KEM (e.g. only `sntrup761x25519`) |
| `SSH-MAC-SHA1` | LOW | HMAC-SHA1 MACs offered |
| `SSH-HOSTKEY-CLASSICAL` / `SSH-HOSTKEY-PQC` | HIGH (MEDIUM if only P-384/P-521) / INFO | Classical / post-quantum (`ssh-mldsa44-ed25519`, OpenSSH 10.6+) SSH host keys |
| `KEY-RSA-WEAK`, `KEY-DSA`, `KEY-EC-WEAK` | CRITICAL | Broken key sizes or algorithms |
| `KEY-RSA-2048` | HIGH | Migrate as soon as possible (NIST limit: 2030) |
| `KEY-CLASSICAL-TRANSITIONAL` | HIGH | 256-bit ECC, EdDSA and other classical keys: migrate as soon as possible (disallowed after 2035) |
| `KEY-CLASSICAL-STRONG` | MEDIUM | RSA >= 3072, P-384, P-521: migrate before 2030 |
| `KEY-PQC` | INFO | ML-DSA / SLH-DSA / ML-KEM key |
| `CERT-SIG-WEAK` | CRITICAL | MD5/SHA-1 signature on a non-root certificate |
| `CERT-EXPIRED` / `CERT-EXPIRING` | HIGH / MEDIUM | Expired / expiring in < 14 days |
| `CERT-CA-P256` | HIGH | Public CA with an ECDSA P-256 key in the chain (deadline 2027-03-15) |
| `CERT-VALIDITY-LONG` | LOW | Public leaf valid > 100 days (deadline 2027-03-15) |
| `FW-ROT-CLASSICAL` | HIGH | Secure Boot / firmware certificate with a classical algorithm |
| `FW-NO-X509`, `SB-DISABLED` | INFO / HIGH | No certificates found in an image / Secure Boot disabled |
| `CNSA2-*` | HIGH | Below CNSA 2.0 (only with `--profile cnsa2`) |

## Coverage and limits

sslq automates the network, host, Secure Boot and firmware-certificate parts of the inventory. The
report lists what still has to be done another way:

* IPsec/IKEv2, OpenVPN, WireGuard and proprietary VPN tunnels (use `ike-scan`, device configuration and the vendor)
* Cryptography inside in-house code and binaries (software CBOM tools / SAST)
* HSMs, internal PKI, secret managers, encryption at rest
* Code signing, S/MIME, DKIM, e-signature, JWT
* CNSA 2.0 requirements in procurement and vendor PQC readiness (process, not scanning)

Other limits: the TLS prober reports what the server negotiates with sslq, not with every client.
Firmware carving only finds X.509 certificates (raw keys or proprietary formats need the vendor).
Host scanning skips test/fixture directories and collapses embedded CA bundles unless
`--include-trust-store` is given.

## Upgrading from 1.x

* `-u`, `-f`, `-j`, `-t`, `-v` and `--no-color` work as before.
* The JSON format changed: it now contains `meta`, `summary`, `assets` and `findings`.
* OpenSSL 3.5 is no longer needed on the scanning machine.
* Default report language is Spanish; use `--lang en` for English.

## Development

```
sslq.py                     CLI
sslqlib/
  tlsprobe.py               raw TLS 1.3/1.2 prober, STARTTLS, chain retrieval
  sshprobe.py               SSH KEXINIT parser
  certinfo.py               X.509 / key metadata
  hostscan.py               files, sshd_config, EFI signature lists, firmware carving
  trust.py                  public trust store, internal/external exposure
  rules.py                  classification rules and actions (es/en)
  inventory.py              targets, nmap import, orchestration, merge, baseline
  report.py                 console, Markdown, HTML, CycloneDX CBOM
collectors/windows_inventory.ps1
tests/test_sslq.py
```

```bash
pip install pytest && python3 -m pytest -q
```

New rules go in `sslqlib/rules.py`: return findings with `F(rule, severity, horizon, title, detail,
action, refs)` and add a generic title to `RULE_TITLES`.

## References

* NSA, *NSA Advises Immediate Transition to Post-Quantum Cryptography* (2026-12-02) and *Immediate Actions to Push Toward Post-Quantum*
* NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*
* FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 (LMS/XMSS)
* NSA CNSA 2.0
* RFC 8446 (TLS 1.3), RFC 8996 (TLS 1.0/1.1 deprecation), RFC 9142 (SSH key exchange updates)
* Segu-Info, *Preparación para la transición a la criptografía poscuántica* (2026-12-04)

Only scan systems you own or are explicitly authorised to assess.

## License

MIT - see [LICENSE](LICENSE).
