"""Shared HTTP client with retries, headers, and optional proxy support."""

from __future__ import annotations

import atexit
import threading
import time
from typing import Any

import httpx

from rangus.core.config import settings

# Status codes worth retrying; any other error status fails immediately.
_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})

_client: httpx.Client | None = None
_client_lock = threading.Lock()


def get_client() -> httpx.Client:
    """Return a new configured httpx client."""
    kwargs: dict[str, Any] = {
        "headers": {"User-Agent": settings.user_agent},
        "timeout": settings.timeout,
        "follow_redirects": True,
    }
    if settings.proxy:
        kwargs["proxy"] = settings.proxy
    return httpx.Client(**kwargs)


def _shared_client() -> httpx.Client:
    """
    One client for the whole process, so repeated requests to the same host
    (e.g. one per dork) reuse the keep-alive connection instead of a new TLS
    handshake each time. httpx.Client is thread-safe.
    """
    global _client
    with _client_lock:
        if _client is None:
            _client = get_client()
            atexit.register(_client.close)
        return _client


def _get(url: str, retries: int | None) -> httpx.Response:
    """GET `url`, retrying network errors and transient statuses with backoff."""
    attempts = settings.max_retries if retries is None else retries
    last_exc: Exception | None = None

    for attempt in range(1, attempts + 1):
        try:
            resp = _shared_client().get(url)
        except httpx.TransportError as exc:  # includes timeouts
            last_exc = exc
        else:
            if resp.status_code not in _RETRY_STATUSES:
                try:
                    return resp.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    raise RuntimeError(f"Request failed: {exc}") from exc
            last_exc = httpx.HTTPStatusError(
                f"Server error '{resp.status_code}'", request=resp.request, response=resp
            )
        if attempt < attempts:
            time.sleep(1.5 * attempt)

    raise RuntimeError(f"Failed after {attempts} attempts: {last_exc}") from last_exc


def fetch_json(url: str, retries: int | None = None) -> Any:
    """GET a URL and return parsed JSON, with simple retries on transient errors."""
    resp = _get(url, retries)
    try:
        return resp.json()
    except ValueError as exc:
        raise RuntimeError(f"Invalid JSON from {url}") from exc


def fetch_text(url: str, retries: int | None = None) -> str:
    """GET a URL and return text, with simple retries on transient errors."""
    return _get(url, retries).text


def post_json(url: str, payload: dict[str, Any]) -> None:
    """
    POST `payload` as JSON (e.g. to a chat webhook). Single attempt, never
    retried, so a slow server can't cause a duplicate message.
    Raises RuntimeError on failure.
    """
    try:
        _shared_client().post(url, json=payload).raise_for_status()
    except httpx.HTTPError as exc:
        raise RuntimeError(f"POST failed: {exc}") from exc
