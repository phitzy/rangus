"""Shared HTTP client with retries, headers, and optional proxy support."""

from __future__ import annotations

import time
from typing import Any

import httpx
from rangus.core.config import settings


def get_client() -> httpx.Client:
    """Return a configured httpx client."""
    kwargs: dict[str, Any] = {
        "headers": {"User-Agent": settings.user_agent},
        "timeout": settings.timeout,
        "follow_redirects": True,
    }
    if settings.proxy:
        kwargs["proxy"] = settings.proxy
    return httpx.Client(**kwargs)


def fetch_json(url: str, retries: int = 3) -> list | dict:
    """GET a URL and return parsed JSON, with simple retries on transient errors."""
    last_exc: Exception | None = None

    for attempt in range(1, retries + 1):
        try:
            with get_client() as client:
                resp = client.get(url)
                # Retry on common transient server errors
                if resp.status_code in {502, 503, 504}:
                    raise httpx.HTTPStatusError(
                        f"Server error '{resp.status_code}'",
                        request=resp.request,
                        response=resp,
                    )
                resp.raise_for_status()
                return resp.json()
        except (httpx.TimeoutException, httpx.HTTPStatusError, httpx.TransportError) as exc:
            last_exc = exc
            if attempt < retries:
                sleep_for = 1.5 * attempt
                time.sleep(sleep_for)
            continue

    raise RuntimeError(f"Failed after {retries} attempts: {last_exc}") from last_exc


def fetch_text(url: str, retries: int = 3) -> str:
    """GET a URL and return text, with simple retries on transient errors."""
    last_exc: Exception | None = None

    for attempt in range(1, retries + 1):
        try:
            with get_client() as client:
                resp = client.get(url)
                if resp.status_code in {502, 503, 504}:
                    raise httpx.HTTPStatusError(
                        f"Server error '{resp.status_code}'",
                        request=resp.request,
                        response=resp,
                    )
                resp.raise_for_status()
                return resp.text
        except (httpx.TimeoutException, httpx.HTTPStatusError, httpx.TransportError) as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(1.5 * attempt)
            continue

    raise RuntimeError(f"Failed after {retries} attempts: {last_exc}") from last_exc
