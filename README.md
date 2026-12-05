<p align="center">
  <img src="assets/banner.svg" alt="sslq - Post-Quantum Cryptographic Inventory" width="100%">
</p>

<h1 align="center">sslq - Post-Quantum Cryptographic Inventory</h1>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.8+-blue.svg" alt="Python 3.8+"></a>
  <img src="https://img.shields.io/badge/output-CycloneDX%201.6%20CBOM-informational" alt="CycloneDX CBOM">
</p>

**sslq** builds the cryptographic inventory that the NSA asked organisations to start with on
2 December 2026 (*"NSA Advises Immediate Transition to Post-Quantum Cryptography"*): public-key
algorithms, digital signatures and firmware-validation mechanisms. It then classifies every finding
against **NIST IR 8547** (or **CNSA 2.0**) and produces a prioritised action plan with concrete
remediation steps.

```
python3 sslq.py -f targets.txt --host --efi --html report.html --cbom cbom.json -j scan.json
```

---

## What it inventories

| Layer | How | What you get |
|---|---|---|
| **TLS services** (HTTPS, any port) | Own TLS 1.3 prober: an empty `key_share` forces a HelloRetryRequest naming each group the server supports. Works from any Python, no OpenSSL 3.5 needed on the scanner | Supported and preferred groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, draft Kyber, classical), protocol versions, weak suite categories (NULL/EXPORT/ANON/RC4/DES/3DES/static RSA), full certificate chain |
| **STARTTLS services** | SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL | Same as above |
| **SSH** | Server's cleartext `SSH_MSG_KEXINIT` | KEX (`mlkem768x25519-sha256`, `sntrup761x25519`, legacy SHA-1), host key, cipher and MAC algorithms |
| **Hosts** (`--host`) | Walks config/key directories | Certificates, private/public keys (metadata only, never key material), OpenSSH keys (public half read even when encrypted), `authorized_keys`, `sshd_config` |
| **Secure Boot** (`--efi`, `--esl`) | Parses `EFI_SIGNATURE_LIST` from efivarfs or exported `.esl` files | PK / KEK / db certificates (the hardware root of trust) |
| **Firmware images** (`--firmware`) | Carves DER/PEM X.509 certificates | Signing certificates embedded in BIOS/BMC/device images |
| **Windows** | `collectors/windows_inventory.ps1` (read-only) | Certificate stores, Secure Boot PK/KEK/db, OpenSSH keys, Schannel curves/suites, HTTP.sys bindings |

Network targets can come from `-u`, a file (`-f`) or an **nmap `-sV` XML** report (`--nmap`).

## Classification

Each finding has a severity, a horizon and an action:

| Severity | Examples | Horizon |
|---|---|---|
| CRITICAL | RSA < 2048, DSA, MD5/SHA-1 signatures, SSLv3, NULL/EXPORT/RC4/anon suites, `ssh-dss`, `diffie-hellman-group1-sha1` | Immediate |
| HIGH | **Classical-only key exchange on TLS/SSH** (harvest-now-decrypt-later, fixable today), no TLS 1.3, static RSA key exchange, TLS 1.0/1.1, **classical firmware / Secure Boot roots of trust** (NSA priority), public CA with ECDSA P-256 in the chain (Chrome, 2027-03-15) | Immediate / dated |
| MEDIUM | RSA-2048 (secure today, deprecated after 2030), ML-KEM supported but not preferred, certificates expiring < 14 days | Plan before 2030 |
| LOW | RSA >= 3072, ECC, EdDSA (transitional: they only buy time against classical attacks), public certificates valid > 100 days | Before 2035 / 2027-03-15 |
| INFO | ML-KEM / ML-DSA / SLH-DSA in use | Keep |

`--profile cnsa2` applies NSA CNSA 2.0 instead: ML-KEM-1024 for key establishment, ML-DSA-87 for
signatures, LMS/XMSS for firmware. `X25519MLKEM768` is good for the public web but **does not meet
CNSA 2.0**.

## Outputs

* **Console** summary grouped by horizon (`-v` for locations and remediation commands)
* **HTML / Markdown** report structured on the three NSA steps: inventory, assess risk, prioritise and implement
* **JSON** with every asset and finding (`-j`)
* **CycloneDX 1.6 CBOM** (`--cbom`) validated against the official schema, to merge with software CBOMs from other tools
* **Baseline diff** (`--baseline previous.json`): new, resolved and *unverified* findings (an unreachable asset is never reported as fixed)
* **Exit code** `2` with `--fail-on high` (or `critical`, `medium`, `low`) for CI and monitoring

## Usage

```bash
pip install -r requirements.txt

# Web and mail estate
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

# Monthly tracking
python3 sslq.py -f targets.txt -j 2027-01.json --baseline 2026-12.json --html delta.html

# CNSA 2.0, English report, fail the pipeline on HIGH or worse
python3 sslq.py -f targets.txt --profile cnsa2 --lang en --fail-on high
```

Target syntax: `https://host`, `host:port`, `smtp://host:587`, `imap://`, `pop3://`, `ftp://`,
`ldap://`, `postgres://`, `ssh://host:22`. Ports 25/587/143/110/21/389/5432 use STARTTLS
automatically. The report language defaults to Spanish (`--lang en` for English).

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

Each TLS target costs about 25 short connections; coordinate with the SOC/IPS and tune `--threads`.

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

## References

* NSA, *NSA Advises Immediate Transition to Post-Quantum Cryptography* (2026-12-02) and *Immediate Actions to Push Toward Post-Quantum*
* NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*
* FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 (LMS/XMSS)
* NSA CNSA 2.0
* Segu-Info, *Preparación para la transición a la criptografía poscuántica* (2026-12-04)

Only scan systems you are authorised to assess.

## License

MIT - see [LICENSE](LICENSE).
