"""Shared HTTP client with retries, headers, and optional proxy support."""

from __future__ import annotations

import atexit
import re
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


# Query parameters that may carry credentials; masked in every error message.
_SECRET_PARAM_RE = re.compile(
    r"([?&](?:api_?key|apikey|key|token|access_token)=)[^&\s'\"]+", re.IGNORECASE
)


def redact(text: str) -> str:
    """Mask credential-looking query parameters (e.g. ?api_key=...) in `text`."""
    return _SECRET_PARAM_RE.sub(r"\g<1>***", text)


class HTTPError(RuntimeError):
    """A request failed. `status` is the last HTTP status, or None for network errors."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(redact(message))
        self.status = status


_MAX_RETRY_AFTER = 30.0


def _retry_delay(attempt: int, resp: httpx.Response | None) -> float:
    """Seconds to wait before the next attempt: the server's Retry-After if sane, else backoff."""
    backoff = 1.5 * attempt
    if resp is None:
        return backoff
    if resp.status_code == 429:
        backoff = 5.0 * attempt  # rate limited: back off harder than for a server error
    try:
        asked = float(resp.headers.get("retry-after", ""))
    except ValueError:
        return backoff
    return min(max(asked, backoff), _MAX_RETRY_AFTER)


def _get(
    url: str,
    retries: int | None,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """
    GET `url`, retrying network errors and transient statuses with backoff.
    A read timeout is not retried: the server got the request and was too slow
    to answer, so asking again usually just waits out the full timeout again.
    """
    attempts = settings.max_retries if retries is None else retries
    kwargs: dict[str, Any] = {"timeout": timeout} if timeout else {}
    if headers:
        kwargs["headers"] = headers  # merged with the client's default headers
    last_exc: Exception | None = None
    last_status: int | None = None

    for attempt in range(1, attempts + 1):
        retry_resp: httpx.Response | None = None  # a retryable response from this attempt
        try:
            resp = _shared_client().get(url, **kwargs)
        except httpx.ReadTimeout as exc:
            raise HTTPError(f"Timed out waiting for a response: {exc!r}") from exc
        except httpx.TransportError as exc:  # connect errors and other timeouts
            last_exc = exc
        else:
            retry_resp = resp
            if resp.status_code not in _RETRY_STATUSES:
                try:
                    return resp.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    raise HTTPError(f"Request failed: {exc}", resp.status_code) from exc
            last_status = resp.status_code
            last_exc = httpx.HTTPStatusError(
                f"Server error '{resp.status_code}'", request=resp.request, response=resp
            )
        if attempt < attempts:
            time.sleep(_retry_delay(attempt, retry_resp))

    raise HTTPError(f"Failed after {attempts} attempts: {last_exc}", last_status) from last_exc


def fetch(
    url: str,
    retries: int | None = None,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """GET a URL and return the response (after redirects), with retries."""
    return _get(url, retries, timeout, headers)


def fetch_json(
    url: str,
    retries: int | None = None,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    """GET a URL and return parsed JSON, with simple retries on transient errors."""
    resp = _get(url, retries, timeout, headers)
    try:
        return resp.json()
    except ValueError as exc:
        raise HTTPError(f"Invalid JSON from {url}") from exc


def fetch_text(
    url: str,
    retries: int | None = None,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
) -> str:
    """GET a URL and return text, with simple retries on transient errors."""
    return _get(url, retries, timeout, headers).text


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
