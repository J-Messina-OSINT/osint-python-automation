#!/usr/bin/env python3
"""
Extract, deduplicate, and defang/refang common OSINT indicators from raw text.
Standard-library Python only.

Usage:
  python 03-parsing-and-ioc-hygiene/ioc_defang_extract.py fixtures/sample_raw_notes.txt
  python 03-parsing-and-ioc-hygiene/ioc_defang_extract.py fixtures/sample_raw_notes.txt --live
"""

import argparse
import json
import re
from pathlib import Path

URL_RE = re.compile(r"\bhttps?://[^\s<>\"'\]\)]+", re.I)
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b", re.I)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:onion|[a-z]{2,24})\b", re.I
)
SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)

# Prevent local filenames from being misclassified as hostnames
IGNORED_EXTENSIONS = {
    "pdf", "txt", "csv", "json", "jsonl", "html", "htm", "md", "py",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "gz", "tar",
    "png", "jpg", "jpeg", "patch", "sh", "yml", "yaml", "xml",
}


def refang(text: str) -> str:
    """Restore defanged indicators in memory for consistent parsing."""
    out = re.sub(r"\bhxxps://", "https://", text, flags=re.I)
    out = re.sub(r"\bhxxp://", "http://", out, flags=re.I)
    out = out.replace("[.]", ".").replace("(.)", ".")
    out = out.replace("[@]", "@").replace("[at]", "@")
    return out


def defang(indicator: str) -> str:
    """Render an indicator non-clickable for safe inclusion in reports."""
    out = re.sub(r"^https://", "hxxps://", indicator, flags=re.I)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.I)
    out = out.replace("@", "[@]").replace(".", "[.]")
    return out


def extract_iocs(text: str, *, defang_output: bool = True) -> dict[str, list[str]]:
    working = refang(text)

    urls = sorted({m.group(0).rstrip(".,;)") for m in URL_RE.finditer(working)})
    emails = sorted({m.group(0).lower() for m in EMAIL_RE.finditer(working)})
    ipv4s = sorted({m.group(0) for m in IPV4_RE.finditer(working)})
    sha256s = sorted({m.group(0).lower() for m in SHA256_RE.finditer(working)})

    # Strip emails before matching standalone domains, then filter out file extensions
    text_no_emails = EMAIL_RE.sub(" ", working)
    domains: set[str] = set()
    for m in DOMAIN_RE.finditer(text_no_emails):
        candidate = m.group(0).lower()
        tld = candidate.rsplit(".", 1)[-1]
        if tld not in IGNORED_EXTENSIONS:
            domains.add(candidate)

    fmt = defang if defang_output else (lambda s: s)
    return {
        "urls": [fmt(u) for u in urls],
        "domains": [fmt(d) for d in sorted(domains)],
        "ipv4": [fmt(ip) for ip in ipv4s],
        "emails": [fmt(e) for e in emails],
        "sha256": sha256s,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract and defang IOCs from a text file.")
    parser.add_argument("input_file", type=Path, help="Path to raw text or notes file.")
    parser.add_argument("--live", action="store_true", help="Keep indicators refanged (do not defang output).")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output file.")
    args = parser.parse_args()

    raw_text = args.input_file.read_text(encoding="utf-8")
    result = extract_iocs(raw_text, defang_output=not args.live)
    rendered = json.dumps(result, indent=2, ensure_ascii=False)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote extracted IOCs -> {args.out}")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
