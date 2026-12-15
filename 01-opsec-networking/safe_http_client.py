#!/usr/bin/env python3
"""
OPSEC-safe HTTP client pattern using Python's standard library.
Enforces timeouts, rate limiting with jitter, and exponential backoff on 429/5xx.
"""

import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes


class RateLimiter:
    """Enforces a minimum delay plus random jitter between outbound requests."""

    def __init__(self, min_delay_sec: float = 1.5, jitter_sec: float = 0.75) -> None:
        self.min_delay_sec = min_delay_sec
        self.jitter_sec = jitter_sec
        self._last_request_ts: float = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_request_ts
        target_delay = self.min_delay_sec + random.uniform(0.0, self.jitter_sec)
        if self._last_request_ts > 0 and elapsed < target_delay:
            time.sleep(target_delay - elapsed)
        self._last_request_ts = time.monotonic()


def validate_http_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Blocked invalid or non-HTTP(S) URL: {url!r}")


def safe_get(
    url: str,
    *,
    timeout: float = 15.0,
    max_retries: int = 3,
    backoff_base: float = 2.0,
    user_agent: str = DEFAULT_USER_AGENT,
    limiter: RateLimiter | None = None,
) -> HttpResponse:
    validate_http_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": user_agent}, method="GET")

    for attempt in range(max_retries + 1):
        if limiter:
            limiter.wait()

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return HttpResponse(
                    url=resp.geturl(),
                    status=resp.status,
                    headers=dict(resp.headers.items()),
                    body=resp.read(),
                )
        except urllib.error.HTTPError as exc:
            if exc.code not in RETRYABLE_STATUS_CODES or attempt == max_retries:
                raise
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            sleep_sec = float(retry_after) if (retry_after and retry_after.isdigit()) else (
                backoff_base ** attempt + random.uniform(0.2, 0.8)
            )
            time.sleep(sleep_sec)
        except (urllib.error.URLError, TimeoutError):
            if attempt == max_retries:
                raise
            time.sleep(backoff_base ** attempt + random.uniform(0.2, 0.8))

    raise RuntimeError(f"Exhausted retries for {url}")


if __name__ == "__main__":
    # Offline self-check: validates URL guard without sending live network traffic
    for test_url in ("https://example.com", "file:///etc/passwd"):
        try:
            validate_http_url(test_url)
            print(f"[PASS] Allowed URL: {test_url}")
        except ValueError as err:
            print(f"[BLOCKED] {err}")
