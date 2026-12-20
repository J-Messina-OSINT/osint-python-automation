#!/usr/bin/env python3
"""
Build a TLP 2.0 BLUF Markdown intelligence brief from structured JSONL evidence.
Automatically deduplicates records and defangs extracted indicators.

Usage:
  python 04-enrichment-and-reporting/markdown_brief_builder.py fixtures/sample_evidence.jsonl --out raw_data/brief.md
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "03-parsing-and-ioc-hygiene"))

from ioc_defang_extract import (  # noqa: E402
    DOMAIN_RE,
    EMAIL_RE,
    IGNORED_EXTENSIONS,
    IPV4_RE,
    URL_RE,
    defang,
    extract_iocs,
)
from jsonl_deduplicator import deduplicate_jsonl  # noqa: E402


def defang_text(text: str) -> str:
    """Defang live URLs, emails, IPv4 addresses, and domains inside prose."""

    def _defang_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        stripped = raw.rstrip(".,;)")
        trail = raw[len(stripped):]
        return defang(stripped) + trail

    def _defang_domain(match: re.Match[str]) -> str:
        candidate = match.group(0)
        tld = candidate.rsplit(".", 1)[-1].lower()
        if tld in IGNORED_EXTENSIONS:
            return candidate
        return defang(candidate)

    out = URL_RE.sub(_defang_url, text)
    out = EMAIL_RE.sub(lambda m: defang(m.group(0)), out)
    out = IPV4_RE.sub(lambda m: defang(m.group(0)), out)
    out = DOMAIN_RE.sub(_defang_domain, out)
    return out


def render_brief(
    records: list[dict],
    *,
    report_id: str,
    pir: str,
    tlp: str,
    analyst: str,
) -> str:
    """Render a TLP 2.0 BLUF Markdown brief with defanged summaries and IOCs."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    combined_text = "\n".join(
        f"{r.get('source_url', '')} {r.get('summary', '')}" for r in records
    )
    iocs = extract_iocs(combined_text, defang_output=True)

    lines = [
        f"# OSINT Brief: `{report_id}`",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Report ID** | `{report_id}` |",
        f"| **Generated (UTC)** | `{now_utc}` |",
        f"| **Handling (TLP 2.0)** | `{tlp}` |",
        f"| **Analyst** | `{analyst}` |",
        f"| **PIR / Scope** | {pir} |",
        f"| **Unique Evidence Artifacts** | `{len(records)}` |",
        "",
        "---",
        "",
        "## Bottom Line Up Front (BLUF)",
        "",
        "> **[Analyst Action Required]:** Summarize key judgment, confidence level (Low/Moderate/High), and recommended action here based on the corroborated artifacts below.",
        "",
        "---",
        "",
        "## Key Findings & Source Matrix",
        "",
        "| Event ID | Collected (UTC) | Grade | Source | Summary | SHA-256 (Prefix) |",
        "| :--- | :--- | :---: | :--- | :--- | :--- |",
    ]

    for r in records:
        eid = r.get("event_id", "N/A")
        ts = r.get("collected_utc", "N/A")
        grade = r.get("admiralty_grade", "F6")
        src = r.get("source_type", "unknown")
        summary = defang_text(str(r.get("summary", ""))).replace("|", "\\|")
        sha_prefix = str(r.get("raw_sha256", ""))[:12]
        lines.append(f"| `{eid}` | `{ts}` | `{grade}` | `{src}` | {summary} | `{sha_prefix}` |")

    lines.extend(["", "---", "", "## Extracted Indicators (Defanged)", ""])
    has_any = False
    for category in ("domains", "ipv4", "urls", "emails", "sha256"):
        vals = iocs.get(category, [])
        if vals:
            has_any = True
            lines.append(f"### {category.upper()}")
            for v in vals:
                lines.append(f"* `{v}`")
            lines.append("")

    if not has_any:
        lines.append("_No technical indicators extracted from evidence summaries._\n")

    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    """Parse CLI arguments and write the generated Markdown brief."""
    parser = argparse.ArgumentParser(description="Generate a BLUF Markdown brief from JSONL evidence.")
    parser.add_argument("input_jsonl", type=Path, help="Input evidence JSONL file.")
    parser.add_argument("--out", type=Path, default=Path("raw_data/bluf_brief.md"), help="Output Markdown path.")
    parser.add_argument("--report-id", default="OSINT-2026-DEMO-001", help="Report identifier.")
    parser.add_argument("--pir", default="Assess technical footprint and corroborating selectors.", help="PIR statement.")
    parser.add_argument("--tlp", default="TLP:CLEAR", help="TLP 2.0 marking.")
    parser.add_argument("--analyst", default="J-Messina-OSINT", help="Analyst handle.")
    args = parser.parse_args()

    records, total, dropped = deduplicate_jsonl([args.input_jsonl], key="raw_sha256")
    brief_md = render_brief(
        records,
        report_id=args.report_id,
        pir=args.pir,
        tlp=args.tlp,
        analyst=args.analyst,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(brief_md, encoding="utf-8")
    print(f"Generated brief from {len(records)} unique records (dropped {dropped} dupes from {total}) -> {args.out}")


if __name__ == "__main__":
    main()
