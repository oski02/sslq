#!/usr/bin/env python3
"""
sslq - Post-quantum cryptographic inventory for networks, hosts and firmware.

Builds the inventory the NSA (2026-12-02) asks organisations to start with
-public-key algorithms, digital signatures and firmware-validation mechanisms-,
classifies each finding against NIST IR 8547 (or CNSA 2.0) and proposes
prioritised actions.
"""

import argparse
import json
import socket
import os
import sys
import warnings

from sslqlib import __version__
from sslqlib.hostscan import scan_efi, scan_firmware, scan_host
from sslqlib import trust
from sslqlib.inventory import (diff_baseline, finalize, load_reports, meta, parse_nmap_xml, parse_target,
                               scan_network, summarize)
from sslqlib.report import C, cbom, console, html_report, markdown
from sslqlib.rules import SEV_RANK

EPILOG = """
targets (-u / -f):
  https://example.com            TLS on 443
  example.com:8443               TLS on a custom port
  smtp://mail.example.com:587    STARTTLS (smtp, imap, pop3, ftp, ldap, postgres)
  mail.example.com:25            STARTTLS chosen automatically for 25/587/143/110/21/389/5432
  ssh://bastion.example.com      SSH (KEXINIT algorithms)

examples:
  sslq.py -u https://example.com
  sslq.py -f targets.txt --threads 20 --html report.html --cbom cbom.json -j scan.json
  sslq.py --nmap nmap-sV.xml --profile cnsa2 --fail-on high
  sudo sslq.py --host --efi --html host.html
  sslq.py --firmware bios.bin --firmware bmc.bin
  sslq.py -f targets.txt -j today.json --baseline last_month.json

consolidation (external + internal + hosts in one report):
  sslq.py -f public.txt --scope external --label perimetro -j ext.json
  sslq.py --nmap internal.xml --scope internal --label red-interna -j int.json
  sudo sslq.py --host --efi --label srv-web01 -j web01.json
  sslq.py --merge ext.json int.json web01.json --html empresa.html --cbom empresa.cdx.json
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sslq", description=__doc__.strip().splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EPILOG)
    g = p.add_argument_group("network")
    g.add_argument("-u", "--url", action="append", default=[], help="target (repeatable)")
    g.add_argument("-f", "--file", help="file with one target per line")
    g.add_argument("--nmap", help="nmap -sV XML report to import TLS/SSH services from")
    g.add_argument("--starttls", choices=["smtp", "imap", "pop3", "ftp", "ldap", "postgres"],
                   help="force STARTTLS protocol for -u/-f targets")
    g.add_argument("-t", "--timeout", type=float, default=8.0, help="per-connection timeout (default 8)")
    g.add_argument("--threads", type=int, default=10, help="concurrent targets (default 10)")
    g.add_argument("--scope", choices=["auto", "internal", "external"], default="auto",
                   help="exposure of network targets; auto = by resolved IP (private -> internal)")
    g.add_argument("--trust-bundle", help="PEM bundle defining 'public' CAs (default: certifi/OS store)")
    h = p.add_argument_group("host / firmware")
    h.add_argument("--host", action="store_true", help="inventory certificates, keys and sshd_config on this host")
    h.add_argument("--path", action="append", default=[], help="path for --host (repeatable; default: common dirs)")
    h.add_argument("--include-trust-store", action="store_true", help="include system CA trust stores")
    h.add_argument("--efi", action="store_true", help="read UEFI Secure Boot PK/KEK/db (Linux efivarfs, root)")
    h.add_argument("--esl", nargs="+", help="EFI signature list files (e.g. from collectors/windows_inventory.ps1)")
    h.add_argument("--firmware", action="append", default=[], help="firmware image to carve certificates from")
    o = p.add_argument_group("analysis / output")
    o.add_argument("--profile", choices=["nist", "cnsa2"], default="nist",
                   help="nist = NIST IR 8547 (default); cnsa2 = NSA CNSA 2.0 (ML-KEM-1024 / ML-DSA-87)")
    o.add_argument("--lang", choices=["es", "en"], default="es", help="report language (default es)")
    o.add_argument("-j", "--json", help="write full JSON results")
    o.add_argument("--html", help="write HTML report")
    o.add_argument("--md", help="write Markdown report")
    o.add_argument("--cbom", help="write CycloneDX 1.6 CBOM")
    o.add_argument("--label", help="name of this scan source (e.g. perimetro, dmz, srv-web01)")
    o.add_argument("--merge", nargs="+", default=[], help="consolidate previous sslq JSON reports")
    o.add_argument("--baseline", help="previous sslq JSON to diff against (new / resolved findings)")
    o.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="none",
                   help="exit code 2 if a finding at or above this severity exists")
    o.add_argument("-v", "--verbose", action="store_true", help="show locations, affected algorithms and actions in console")
    o.add_argument("-q", "--quiet", action="store_true", help="no console report")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("--version", action="version", version=f"sslq {__version__}")
    return p


def load_targets(args) -> list:
    raw = list(args.url)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            raw += [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
    targets, seen = [], set()
    for r in raw:
        try:
            t = parse_target(r, args.starttls)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            continue
        key = (t["host"], t["port"], t["service"])
        if key not in seen:
            seen.add(key)
            targets.append(t)
    if args.nmap:
        for t in parse_nmap_xml(args.nmap):
            key = (t["host"], t["port"], t["service"])
            if key not in seen:
                seen.add(key)
                targets.append(t)
    return targets


def main(argv=None) -> int:
    try:
        from cryptography.utils import CryptographyDeprecationWarning
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
    except ImportError:
        pass
    args = build_parser().parse_args(argv)
    if args.no_color or not sys.stdout.isatty():
        C.off()
    targets = load_targets(args)
    if args.trust_bundle:
        trust.set_bundle(args.trust_bundle)
    label = args.label or socket.gethostname()
    if not (targets or args.host or args.efi or args.esl or args.firmware or args.merge):
        build_parser().print_help()
        return 1

    assets = []
    if targets:
        def progress(t, res):
            if args.verbose and not args.quiet:
                print(f"[*] {t['service']}://{t['host']}:{t['port']} done", file=sys.stderr)
        if not args.quiet:
            print(f"[*] scanning {len(targets)} network targets...", file=sys.stderr)
        assets += scan_network(targets, args.timeout, args.threads, progress, args.scope, label)
    local = []
    if args.host:
        if os.name == "nt":
            print("[!] --host is POSIX-oriented; on Windows use collectors/windows_inventory.ps1", file=sys.stderr)
        local += scan_host(args.path or None, args.include_trust_store)
    if args.efi or args.esl:
        local += scan_efi(args.esl)
    for fw in args.firmware:
        local += scan_firmware(fw)
    for a in local:
        a["source"], a["exposure"] = label, "host"
    assets += local
    merged_meta = []
    if args.merge:
        prev, merged_meta = load_reports(args.merge)
        assets += prev

    assets, findings = finalize(assets, args.profile, args.lang)
    scope = {"network_targets": len(targets), "exposure": args.scope, "host": bool(args.host),
             "paths": args.path, "efi": bool(args.efi or args.esl), "firmware": args.firmware}
    if merged_meta:
        scope["merged"] = merged_meta
    m = meta(args.profile, args.lang, scope)
    m["label"] = label
    m["trust_store"] = trust.store()["source"] if targets else None
    report = {"meta": m, "summary": summarize(findings),
              "assets": assets, "findings": findings}
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as fh:
            report["baseline"] = diff_baseline(findings, json.load(fh), assets)

    if not args.quiet:
        print(console(report, args.verbose))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False, default=str)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_report(report))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(markdown(report))
    if args.cbom:
        with open(args.cbom, "w", encoding="utf-8") as fh:
            json.dump(cbom(report), fh, indent=2, ensure_ascii=False)
    for label, path in (("JSON", args.json), ("HTML", args.html), ("Markdown", args.md), ("CBOM", args.cbom)):
        if path and not args.quiet:
            print(f"[+] {label}: {path}", file=sys.stderr)

    if args.fail_on != "none":
        limit = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f["severity"]] <= limit for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
