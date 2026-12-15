#!/usr/bin/env python3
"""
Passive Certificate Transparency (crt.sh) JSON parser.
Extracts unique hostnames, certificate date bounds, and issuers without touching target infrastructure.

Usage:
  python 04-enrichment-and-reporting/passive_ct_lookup.py --demo
  python 04-enrichment-and-reporting/passive_ct_lookup.py --domain example.com
"""

import argparse
import json
import urllib.parse
import urllib.request
from pathlib import Path

USER_AGENT = "osint-python-automation/1.0 (passive-ct-research)"

DEMO_CT_RECORDS = [
    {
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "vanguard-maritime.example\nwww.vanguard-maritime.example",
        "not_before": "2026-10-18T09:12:00",
        "not_after": "2027-01-16T09:11:59",
    },
    {
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "*.vanguard-maritime.example\nportal.vanguard-maritime.example",
        "not_before": "2026-11-02T14:40:00",
        "not_after": "2027-01-31T14:39:59",
    },
]


def fetch_crt_sh(domain: str, timeout: float = 20.0) -> list[dict]:
    query = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={query}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def summarize_ct_records(records: list[dict]) -> dict:
    hostnames: set[str] = set()
    issuers: set[str] = set()
    not_before_dates: list[str] = []

    for rec in records:
        raw_names = rec.get("name_value", "")
        for line in raw_names.splitlines():
            host = line.strip().lower().lstrip("*.")
            if host:
                hostnames.add(host)
        if issuer := rec.get("issuer_name"):
            issuers.add(issuer.strip())
        if nb := rec.get("not_before"):
            not_before_dates.append(nb)

    return {
        "certificate_count": len(records),
        "unique_hostnames": sorted(hostnames),
        "earliest_cert_utc": min(not_before_dates) if not_before_dates else None,
        "latest_cert_utc": max(not_before_dates) if not_before_dates else None,
        "issuers": sorted(issuers),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse passive Certificate Transparency logs (crt.sh).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", action="store_true", help="Run against built-in synthetic CT records offline.")
    group.add_argument("--file", type=Path, help="Parse a locally saved crt.sh JSON export.")
    group.add_argument("--domain", type=str, help="Query crt.sh passively for a target domain.")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output file.")
    args = parser.parse_args()

    if args.demo:
        records = DEMO_CT_RECORDS
    elif args.file:
        records = json.loads(args.file.read_text(encoding="utf-8"))
    else:
        records = fetch_crt_sh(args.domain)

    summary = summarize_ct_records(records)
    rendered = json.dumps(summary, indent=2, ensure_ascii=False)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
        print(f"Saved CT summary -> {args.out}")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
