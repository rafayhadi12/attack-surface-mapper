"""
Attack Surface Mapper - Main CLI
-------------------------------------
Runs passive OSINT reconnaissance against a domain and produces a
professional PDF "attack surface overview" report.

Usage:
    python3 map_and_report.py example.com
    python3 map_and_report.py example.com --output report.pdf --client "Your Name"
"""

import argparse
import os

from recon import run_recon
from report_generator import generate_pdf_report


def main():
    parser = argparse.ArgumentParser(description="Attack Surface Mapper + PDF Report Generator")
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--output", default=None, help="Output PDF filename")
    parser.add_argument("--client", default="Attack Surface Mapper", help="Name to show as 'Prepared by'")
    parser.add_argument("--max-probe", type=int, default=30,
                         help="Max discovered subdomains to actively resolve/fingerprint")
    args = parser.parse_args()

    print("=" * 60)
    print("  ATTACK SURFACE MAPPER")
    print("=" * 60)
    print()
    print("NOTE: Only map domains you own or have explicit permission")
    print("to assess. Uses passive, public data sources only.")
    print()

    result = run_recon(args.domain, args.max_probe)

    if not args.output:
        safe_name = args.domain.replace(".", "_")
        args.output = f"attack_surface_{safe_name}.pdf"

    print(f"\n[*] Generating PDF report: {args.output}")
    generate_pdf_report(result, args.output, prepared_by=args.client)

    print(f"[*] Done! Report saved to: {os.path.abspath(args.output)}")
    print(f"\n[*] Subdomains found: {result['total_subdomains_found']} | Live hosts: {len(result['live_hosts'])}")


if __name__ == "__main__":
    main()
