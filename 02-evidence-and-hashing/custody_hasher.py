#!/usr/bin/env python3
"""
Chain-of-custody SHA-256 manifest generator and integrity verifier.

Usage:
  python 02-evidence-and-hashing/custody_hasher.py fixtures --out raw_data/manifest.json
  python 02-evidence-and-hashing/custody_hasher.py --verify raw_data/manifest.json
"""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

CHUNK_SIZE = 65536


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(target_dir: Path, out_path: Path) -> dict:
    target_dir = target_dir.resolve()
    out_resolved = out_path.resolve()
    entries: list[dict] = []

    for file_path in sorted(p for p in target_dir.rglob("*") if p.is_file()):
        if file_path.resolve() == out_resolved:
            continue
        entries.append({
            "rel_path": file_path.relative_to(target_dir).as_posix(),
            "size_bytes": file_path.stat().st_size,
            "sha256": sha256_file(file_path),
        })

    manifest = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root_dir": str(target_dir),
        "file_count": len(entries),
        "files": entries,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify_manifest(manifest_path: Path) -> bool:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    root_dir = Path(manifest["root_dir"])
    all_ok = True

    for item in manifest["files"]:
        full_path = root_dir / item["rel_path"]
        if not full_path.exists():
            print(f"[MISSING]  {item['rel_path']}")
            all_ok = False
            continue
        actual_hash = sha256_file(full_path)
        if actual_hash != item["sha256"]:
            print(f"[MODIFIED] {item['rel_path']} (expected {item['sha256'][:12]}, got {actual_hash[:12]})")
            all_ok = False
        else:
            print(f"[OK]       {item['rel_path']} ({actual_hash[:12]}...)")

    return all_ok


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or verify SHA-256 chain-of-custody manifests.")
    parser.add_argument("target_dir", nargs="?", type=Path, help="Directory of artifacts to hash.")
    parser.add_argument("--out", type=Path, default=Path("raw_data/custody_manifest.json"), help="Output manifest path.")
    parser.add_argument("--verify", type=Path, default=None, help="Verify an existing manifest JSON file.")
    args = parser.parse_args()

    if args.verify:
        ok = verify_manifest(args.verify)
        raise SystemExit(0 if ok else 1)

    if not args.target_dir or not args.target_dir.is_dir():
        parser.error("Provide a valid target_dir to hash, or use --verify <manifest.json>.")

    manifest = build_manifest(args.target_dir, args.out)
    print(f"Hashed {manifest['file_count']} files -> {args.out}")


if __name__ == "__main__":
    main()
