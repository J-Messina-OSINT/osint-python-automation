#!/usr/bin/env python3
"""
Deduplicate JSONL evidence streams and optionally export a clean CSV table.
Standard-library Python only.

Usage:
  python 03-parsing-and-ioc-hygiene/jsonl_deduplicator.py fixtures/sample_evidence.jsonl --key raw_sha256 --out raw_data/deduped.jsonl
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path


def record_fingerprint(record: dict, key: str | None) -> str:
    if key and record.get(key) is not None:
        return f"{key}:{record[key]}"
    canonical = json.dumps(record, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def deduplicate_jsonl(
    input_paths: list[Path],
    *,
    key: str | None = None,
) -> tuple[list[dict], int, int]:
    seen: set[str] = set()
    unique_records: list[dict] = []
    total_read = 0

    for path in input_paths:
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total_read += 1
                rec = json.loads(line)
                fp = record_fingerprint(rec, key)
                if fp not in seen:
                    seen.add(fp)
                    unique_records.append(rec)

    dropped = total_read - len(unique_records)
    return unique_records, total_read, dropped


def write_jsonl(records: list[dict], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def write_csv(records: list[dict], csv_path: Path) -> None:
    if not records:
        return
    fieldnames: list[str] = []
    for rec in records:
        for k in rec.keys():
            if k not in fieldnames:
                fieldnames.append(k)

    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for rec in records:
            flat = {
                k: (json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v)
                for k, v in rec.items()
            }
            writer.writerow(flat)


def main() -> None:
    parser = argparse.ArgumentParser(description="Deduplicate one or more JSONL evidence files.")
    parser.add_argument("inputs", nargs="+", type=Path, help="Input JSONL file(s).")
    parser.add_argument("--key", default="raw_sha256", help="Field to deduplicate on (use '' for full-record hash).")
    parser.add_argument("--out", type=Path, default=None, help="Output deduplicated JSONL path.")
    parser.add_argument("--csv", type=Path, default=None, help="Optional CSV export path.")
    args = parser.parse_args()

    dedup_key = args.key or None
    unique, total, dropped = deduplicate_jsonl(args.inputs, key=dedup_key)

    if args.out:
        write_jsonl(unique, args.out)
    if args.csv:
        write_csv(unique, args.csv)

    print(f"Processed {total} records | Kept {len(unique)} unique | Dropped {dropped} duplicate(s)")


if __name__ == "__main__":
    main()
