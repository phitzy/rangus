"""Domain normalization and host matching shared by every module."""

from __future__ import annotations

import re

# One hostname: dot-separated labels of letters, digits, hyphens and underscores.
_HOST_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://")


def normalize_domain(domain: str) -> str:
    """
    Return `domain` in the canonical form used everywhere (lowercase, no
    scheme, path, port or trailing dot), or raise ValueError if it isn't one.

        " Example.COM. "            -> "example.com"
        "https://example.com/about" -> "example.com"
    """
    d = _SCHEME_RE.sub("", domain.strip().lower())
    d = d.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if "." not in d or not _HOST_RE.fullmatch(d):
        raise ValueError(f"Invalid domain: {domain.strip()}")
    return d


def is_hostname(name: str) -> bool:
    """True if `name` (already lowercase) looks like a hostname."""
    return bool(_HOST_RE.fullmatch(name))


def in_domain(host: str, domain: str) -> bool:
    """True if `host` is `domain` itself or one of its subdomains (both lowercase)."""
    return host == domain or host.endswith("." + domain)
