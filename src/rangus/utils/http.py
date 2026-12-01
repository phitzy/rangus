"""Shared HTTP client with retries, headers, and optional proxy support."""

from __future__ import annotations

import httpx
from rangus.core.config import settings


def get_client() -> httpx.Client:
    """Return a configured httpx client."""
    proxies = settings.proxy if settings.proxy else None
    return httpx.Client(
        headers={"User-Agent": settings.user_agent},
        timeout=settings.timeout,
        proxies=proxies,
        follow_redirects=True,
    )


# Convenience helpers (fetch_text, fetch_json, etc.) will live here.
