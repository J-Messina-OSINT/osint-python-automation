#!/usr/bin/env python3
"""
Immutable raw artifact archiver with JSON metadata sidecars.

Usage:
  python 02-evidence-and-hashing/snapshot_archiver.py --demo
"""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def archive_artifact(
    raw_bytes: bytes,
    *,
    source_url: str,
    out_dir: Path,
    extension: str = "html",
    admiralty_grade: str = "F6",
    analyst_note: str = "",
) -> tuple[Path, Path]:
    now = datetime.now(timezone.utc)
    utc_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    utc_slug = now.strftime("%Y%m%dT%H%M%SZ")
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    ext = extension.lstrip(".")
    base_name = f"{utc_slug}_{sha256_hex[:12]}"
    out_dir.mkdir(parents=True, exist_ok=True)

    artifact_path = out_dir / f"{base_name}.{ext}"
    sidecar_path = out_dir / f"{base_name}.meta.json"

    if artifact_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing evidence artifact: {artifact_path}")

    artifact_path.write_bytes(raw_bytes)
    metadata = {
        "collected_utc": utc_iso,
        "source_url": source_url,
        "artifact_file": artifact_path.name,
        "size_bytes": len(raw_bytes),
        "sha256": sha256_hex,
        "admiralty_grade": admiralty_grade,
        "analyst_note": analyst_note,
    }
    sidecar_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    return artifact_path, sidecar_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Archive raw artifacts with SHA-256 metadata sidecars.")
    parser.add_argument("--out-dir", type=Path, default=Path("raw_data/snapshots"), help="Archive destination.")
    parser.add_argument("--demo", action="store_true", help="Write a synthetic offline HTML capture for testing.")
    args = parser.parse_args()

    if args.demo:
        demo_html = b"<html><body><h1>Synthetic Snapshot</h1><p>Test capture for chain of custody.</p></body></html>"
        art, meta = archive_artifact(
            demo_html,
            source_url="https://meridian-freight.example/about",
            out_dir=args.out_dir,
            extension="html",
            admiralty_grade="B2",
            analyst_note="Offline demo capture verifying deterministic naming and sidecar generation.",
        )
        print(f"Archived: {art}\nSidecar:  {meta}")
    else:
        print("Import archive_artifact() from your collector, or run with --demo to test locally.")


if __name__ == "__main__":
    main()
