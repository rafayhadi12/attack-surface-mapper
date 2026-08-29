# Attack Surface Mapper

A passive OSINT (open-source intelligence) tool that maps an
organization's publicly discoverable attack surface — the first step
of any professional red team or security assessment — and generates
a clean PDF report.

## What it does

- **Subdomain discovery** via Certificate Transparency logs (crt.sh) —
  every SSL certificate ever issued for a domain is publicly logged,
  so this reveals subdomains without touching the target's servers
- **DNS resolution** — standard public DNS lookups, same as any browser
- **WHOIS lookup** — public domain registration info (registrar,
  creation/expiry dates, name servers)
- **Passive fingerprinting** — for live subdomains, a single standard
  HTTP GET request (like visiting the page) to note the server
  software, page title, etc.

## Why this matters for clients

Organizations often lose track of old subdomains, forgotten staging
servers, or test environments that are still publicly live — these
are common entry points attackers look for first. This report gives
a clear picture of what's actually exposed.

## Scope & Legality — Read First

This tool only:
- Queries public data sources (crt.sh, DNS, WHOIS)
- Makes standard, unauthenticated HTTP requests (equivalent to a
  browser visiting a page)

It does **not**:
- Port scan
- Attempt exploitation of any kind
- Brute-force or guess credentials
- Send excessive/abusive traffic

Even though every technique here is passive and uses public data,
**always get written authorization before mapping a domain you don't
own**. Some organizations' policies prohibit any reconnaissance
without permission, even passive recon.

## Setup

```bash
pip install requests dnspython python-whois reportlab flask --break-system-packages
```

## Usage

```bash
python3 map_and_report.py example.com
```

This will:
1. Discover subdomains via certificate transparency logs
2. Resolve DNS for each
3. Fetch WHOIS registration info
4. Passively fingerprint live hosts
5. Generate a PDF report

### Options

```bash
# Custom output filename and "prepared by" name
python3 map_and_report.py example.com --output client_recon.pdf --client "Your Name"

# Limit how many discovered subdomains get actively probed (faster, lighter)
python3 map_and_report.py example.com --max-probe 15
```

### Just the recon, no PDF (for testing)

```bash
python3 recon.py example.com
```

## Web Dashboard (optional)

A login-protected web dashboard lets you trigger scans from a browser,
view scan history, and download PDF reports — no command line needed
once it's running.

```bash
cd dashboard
export MAPPER_USERNAME="youradminname"
export MAPPER_PASSWORD="a-strong-password"
python3 app.py
```

Then open http://localhost:5001, log in, type a domain, and click
"Run scan". Every scan is saved to history so you can revisit past
results and re-download reports anytime.

## Selling This as a Service

This pairs naturally with the [Website Security Scanner] as a combined
"Attack Surface + Security Audit" package:

1. Get written authorization from the client
2. Run the attack surface map first — this often reveals forgotten
   subdomains the client didn't know were live
3. Run the website security scanner against the main domain (and any
   interesting subdomains found)
4. Deliver both PDF reports together as a more complete package

Suggested pricing: since this adds real investigative value (finding
forgotten assets), it can be priced higher than a single-site scan —
around $25–50 depending on domain size and platform.

## Files

- `recon.py` — core recon engine (subdomain discovery, DNS, WHOIS, fingerprinting)
- `report_generator.py` — turns recon results into a PDF
- `map_and_report.py` — the command you actually run (does both)
