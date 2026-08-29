"""
Attack Surface Mapper - Core Recon Engine
------------------------------------------------
Maps an organization's PUBLIC attack surface using entirely passive,
legal data sources:

  - Subdomain discovery via Certificate Transparency logs (crt.sh) -
    this is public data that anyone can query; it does not touch the
    target's infrastructure at all.
  - DNS resolution - standard public DNS lookups (same as your browser
    does every time you visit a site).
  - WHOIS - public domain registration records.
  - Passive HTTP fingerprinting - for subdomains that are live, a
    single standard GET request (same as a browser) to see what's
    running - no scanning, no exploitation, no brute forcing.

Scope & Legality:
This tool only reads PUBLICLY AVAILABLE information and makes
standard, unauthenticated HTTP requests equivalent to visiting a page
in a browser. It performs no port scanning, no exploitation, no
credential testing, no denial-of-service. Still, always get
authorization before mapping a domain you don't own - some
organizations consider even passive recon against them without
permission to be against their policies.

Usage:
    python3 recon.py example.com
"""

import sys
import socket
import json
import argparse
import datetime
from urllib.parse import urlparse

import requests
import dns.resolver

try:
    import whois
except ImportError:
    whois = None

TIMEOUT = 10
requests.packages.urllib3.disable_warnings()


def get_subdomains_crtsh(domain: str) -> list:
    """
    Queries crt.sh (a public Certificate Transparency log search engine).
    Every SSL certificate issued for a domain is publicly logged - this
    lets us discover subdomains that have ever had a certificate issued,
    without touching the target's servers at all.
    """
    subdomains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=20)
        if resp.status_code == 200:
            data = resp.json()
            for entry in data:
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    if name and "*" not in name and name.endswith(domain):
                        subdomains.add(name)
    except (requests.exceptions.RequestException, json.JSONDecodeError, ValueError) as e:
        print(f"[!] crt.sh lookup failed: {e}")

    return sorted(subdomains)


def resolve_dns(hostname: str) -> dict:
    """Standard public DNS resolution - A records and existence check."""
    result = {"hostname": hostname, "resolves": False, "ips": []}
    try:
        answers = dns.resolver.resolve(hostname, "A", lifetime=5)
        result["resolves"] = True
        result["ips"] = [str(a) for a in answers]
    except Exception:
        try:
            # fallback to plain socket resolution
            ip = socket.gethostbyname(hostname)
            result["resolves"] = True
            result["ips"] = [ip]
        except Exception:
            pass
    return result


def get_whois_info(domain: str) -> dict:
    result = {"registrar": None, "creation_date": None, "expiration_date": None, "name_servers": []}
    if whois is None:
        return result
    try:
        w = whois.whois(domain)
        result["registrar"] = w.registrar
        creation = w.creation_date
        expiration = w.expiration_date
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(expiration, list):
            expiration = expiration[0]
        result["creation_date"] = str(creation) if creation else None
        result["expiration_date"] = str(expiration) if expiration else None
        ns = w.name_servers
        if ns:
            result["name_servers"] = [str(n).lower() for n in (ns if isinstance(ns, list) else [ns])]
    except Exception as e:
        print(f"[!] WHOIS lookup failed: {e}")
    return result


def passive_fingerprint(hostname: str) -> dict:
    """
    A single standard HTTPS (falling back to HTTP) GET request - the
    same request a browser makes when you type the address in. Used
    only to note what's publicly visible, not to probe or exploit.
    """
    result = {
        "hostname": hostname, "live": False, "status_code": None,
        "server": None, "powered_by": None, "title": None, "scheme": None
    }

    for scheme in ("https", "http"):
        try:
            url = f"{scheme}://{hostname}"
            resp = requests.get(url, timeout=TIMEOUT, verify=False, allow_redirects=True)
            result["live"] = True
            result["status_code"] = resp.status_code
            result["scheme"] = scheme
            result["server"] = resp.headers.get("Server")
            result["powered_by"] = resp.headers.get("X-Powered-By")

            # crude title extraction, no HTML parser dependency needed
            text = resp.text[:5000]
            if "<title>" in text.lower():
                start = text.lower().find("<title>") + 7
                end = text.lower().find("</title>", start)
                if end > start:
                    result["title"] = text[start:end].strip()[:100]
            break
        except requests.exceptions.RequestException:
            continue

    return result


def run_recon(domain: str, max_subdomains_to_probe: int = 30) -> dict:
    domain = domain.lower().strip().replace("https://", "").replace("http://", "").rstrip("/")

    print(f"[*] Starting recon on {domain}")
    report = {
        "target": domain,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "whois": {},
        "subdomains": [],
        "live_hosts": [],
    }

    print("[*] Querying certificate transparency logs (crt.sh) for subdomains...")
    subdomains = get_subdomains_crtsh(domain)
    if domain not in subdomains:
        subdomains.insert(0, domain)
    print(f"[*] Found {len(subdomains)} unique subdomains")

    print("[*] Fetching WHOIS record...")
    report["whois"] = get_whois_info(domain)

    print(f"[*] Resolving DNS for discovered subdomains (checking up to {max_subdomains_to_probe})...")
    to_probe = subdomains[:max_subdomains_to_probe]
    for sub in to_probe:
        dns_result = resolve_dns(sub)
        report["subdomains"].append(dns_result)

    # only passively fingerprint hosts that actually resolve, to avoid
    # wasting requests on dead/unregistered subdomains
    live_candidates = [s["hostname"] for s in report["subdomains"] if s["resolves"]]
    print(f"[*] {len(live_candidates)} subdomains resolve - passively fingerprinting each...")
    for host in live_candidates:
        fp = passive_fingerprint(host)
        if fp["live"]:
            report["live_hosts"].append(fp)

    report["total_subdomains_found"] = len(subdomains)
    report["total_probed"] = len(to_probe)

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Attack Surface Mapper - Passive OSINT Recon")
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--max-probe", type=int, default=30,
                         help="Max number of discovered subdomains to actively resolve/fingerprint")
    args = parser.parse_args()

    result = run_recon(args.domain, args.max_probe)

    print("\n=== RECON SUMMARY ===")
    print(f"Target: {result['target']}")
    print(f"Registrar: {result['whois'].get('registrar')}")
    print(f"Total subdomains found (crt.sh): {result['total_subdomains_found']}")
    print(f"Live hosts discovered: {len(result['live_hosts'])}")
    for host in result["live_hosts"]:
        print(f"  - {host['scheme']}://{host['hostname']} [{host['status_code']}] "
              f"Server: {host['server']} Title: {host['title']}")
