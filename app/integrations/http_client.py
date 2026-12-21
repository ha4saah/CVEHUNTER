"""Shared resilient HTTP client with rolling-window rate limiting and retries."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Any

import httpx

logger = logging.getLogger("cvehunter.http")


class APIError(RuntimeError):
    """Base exception for external intelligence API failures."""

    def __init__(self, source: str, message: str, status_code: int | None = None) -> None:
        self.source = source
        self.status_code = status_code
        super().__init__(f"[{source}] {message}")


class RateLimitError(APIError):
    """Raised when an upstream API rate limit is exceeded even after backoff."""


class APIUnavailableError(APIError):
    """Raised when an upstream API cannot be reached or returns 5xx errors."""


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window request rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float = 30.0) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = window_seconds
        self._timestamps: deque[float] = deque()
        self._lock = threading.Lock()

    def configure(self, max_requests: int, window_seconds: float = 30.0) -> None:
        with self._lock:
            self.max_requests = max(1, max_requests)
            self.window_seconds = window_seconds

    def acquire(self, max_wait_seconds: float = 35.0) -> None:
        deadline = time.monotonic() + max_wait_seconds
        while True:
            with self._lock:
                now = time.monotonic()
                while self._timestamps and (now - self._timestamps[0]) >= self.window_seconds:
                    self._timestamps.popleft()
                if len(self._timestamps) < self.max_requests:
                    self._timestamps.append(now)
                    return
                wait_for = self.window_seconds - (now - self._timestamps[0]) + 0.05
            if time.monotonic() + wait_for > deadline:
                raise RateLimitError("RateLimiter", f"Rate limit wait exceeded {max_wait_seconds:.0f}s")
            time.sleep(min(wait_for, 1.0))


def fetch_json_with_retry(
    source: str,
    url: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 25.0,
    max_retries: int = 3,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> tuple[Any, int, float]:
    """Execute a GET request returning (json_payload, status_code, latency_ms)."""
    req_headers = {
        "User-Agent": "CVEHUNTER/1.0 (Vulnerability Intelligence & Assessment Framework)",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)

    last_exc: Exception | None = None
    for attempt in range(max_retries):
        if rate_limiter is not None:
            rate_limiter.acquire()
        t0 = time.perf_counter()
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                resp = client.get(url, params=params, headers=req_headers)
            latency_ms = (time.perf_counter() - t0) * 1000.0

            if resp.status_code == 200:
                try:
                    return resp.json(), resp.status_code, latency_ms
                except ValueError as exc:
                    raise APIError(source, f"Invalid JSON response: {exc}", resp.status_code) from exc

            if resp.status_code == 404:
                raise APIError(source, f"Resource not found (HTTP 404) at {url}", 404)

            if resp.status_code in {429, 403}:
                retry_after = resp.headers.get("Retry-After")
                remaining = resp.headers.get("X-RateLimit-Remaining")
                if resp.status_code == 429 or remaining == "0":
                    if attempt < max_retries - 1:
                        delay = float(retry_after) if (retry_after and retry_after.isdigit()) else min(2.0 ** (attempt + 1), 10.0)
                        logger.warning("[%s] Rate limited (HTTP %d); retrying in %.1fs", source, resp.status_code, delay)
                        time.sleep(delay)
                        continue
                    raise RateLimitError(
                        source,
                        f"API rate limit exceeded (HTTP {resp.status_code}). Configure an API key or wait before retrying.",
                        resp.status_code,
                    )
                raise APIError(
                    source,
                    f"Access denied (HTTP {resp.status_code}). Check API key or network policy.",
                    resp.status_code,
                )

            if resp.status_code in {500, 502, 503, 504}:
                if attempt < max_retries - 1:
                    delay = min(1.5 * (2 ** attempt), 8.0)
                    logger.warning("[%s] Upstream HTTP %d; retrying in %.1fs", source, resp.status_code, delay)
                    time.sleep(delay)
                    continue
                raise APIUnavailableError(
                    source, f"Upstream service unavailable (HTTP {resp.status_code}).", resp.status_code
                )

            raise APIError(source, f"Unexpected HTTP {resp.status_code}: {resp.text[:200]}", resp.status_code)

        except (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.TimeoutException) as exc:
            last_exc = exc
            if attempt < max_retries - 1:
                time.sleep(min(1.0 * (2 ** attempt), 5.0))
                continue
            raise APIUnavailableError(source, f"Request timed out after {timeout:.0f}s: {exc}") from exc
        except httpx.RequestError as exc:
            last_exc = exc
            if attempt < max_retries - 1:
                time.sleep(min(1.0 * (2 ** attempt), 5.0))
                continue
            raise APIUnavailableError(source, f"Network error: {exc}") from exc

    raise APIUnavailableError(source, f"Request failed after {max_retries} attempts: {last_exc}")


async def async_fetch_json(
    source: str,
    url: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 25.0,
) -> tuple[Any, int, float]:
    """Asynchronous GET helper for FastAPI/async callers."""
    req_headers = {
        "User-Agent": "CVEHUNTER/1.0 (Vulnerability Intelligence & Assessment Framework)",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, params=params, headers=req_headers)
    except httpx.HTTPError as exc:
        raise APIUnavailableError(source, f"Async request error: {exc}") from exc
    latency_ms = (time.perf_counter() - t0) * 1000.0
    if resp.status_code != 200:
        raise APIError(source, f"HTTP {resp.status_code}: {resp.text[:200]}", resp.status_code)
    return resp.json(), resp.status_code, latency_ms
