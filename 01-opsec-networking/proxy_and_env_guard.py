#!/usr/bin/env python3
"""
Pre-flight OPSEC guardrails for proxy routing and secret management.
- Enforces socks5h:// so DNS resolution occurs remotely (e.g., over Tor).
- Loads .env files without overwriting explicit shell environment variables.
- Masks secrets before logging and verifies .gitignore coverage.
"""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse


def validate_tor_proxy(proxy_url: str) -> str:
    """Require socks5h:// to prevent local ISP DNS leaks."""
    parsed = urlparse(proxy_url.strip())
    if parsed.scheme == "socks5":
        raise RuntimeError(
            f"OPSEC ABORT: '{proxy_url}' uses socks5://, which resolves DNS locally. "
            "Switch to socks5h:// to force remote DNS resolution through the proxy."
        )
    if parsed.scheme != "socks5h" or not parsed.hostname or not parsed.port:
        raise RuntimeError(
            f"OPSEC ABORT: Invalid proxy '{proxy_url}'. Expected format: socks5h://127.0.0.1:9050"
        )
    return proxy_url.strip()


def check_gitignore_protects_env(repo_root: Path) -> bool:
    gitignore = repo_root / ".gitignore"
    if not gitignore.exists():
        return False
    lines = {line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()}
    return ".env" in lines


def load_local_env(env_path: Path, *, check_gitignore: bool = True) -> int:
    """Minimal standard-library .env loader (does not overwrite existing env vars)."""
    if not env_path.exists():
        return 0
    if check_gitignore and env_path.name == ".env":
        if not check_gitignore_protects_env(env_path.resolve().parent):
            print(
                f"[WARN] OPSEC: '{env_path.name}' is not listed in .gitignore under {env_path.resolve().parent.name}/.",
                file=sys.stderr,
            )
    loaded = 0
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value
            loaded += 1
    return loaded


def mask_secret(value: str, visible_chars: int = 4) -> str:
    if len(value) <= visible_chars:
        return "*" * len(value)
    return f"{value[:visible_chars]}{'*' * (len(value) - visible_chars)}"


def require_secret(var_name: str) -> str:
    val = os.getenv(var_name, "").strip()
    if not val:
        raise RuntimeError(f"Missing required secret '{var_name}'. Set it in your local .env file.")
    return val


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    print(f".gitignore protects .env: {check_gitignore_protects_env(root)}")

    for candidate in ("socks5h://127.0.0.1:9050", "socks5://127.0.0.1:9050"):
        try:
            ok = validate_tor_proxy(candidate)
            print(f"[PASS] Proxy verified: {ok}")
        except RuntimeError as exc:
            print(f"[FAIL] {exc}")

    print(f"Masked sample key: {mask_secret('sk_live_example_99887766')}")
