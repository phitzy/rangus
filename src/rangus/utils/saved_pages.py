"""
Read search-result pages saved from a browser (for manual Google dorking).

Supported: "Webpage, HTML only/complete" (.html, .htm), "Webpage, Single
File" (.mhtml, .mht) and plain text (.txt).
"""

from __future__ import annotations

import email
import email.policy
import html
import re
from collections.abc import Iterable
from pathlib import Path

PAGE_SUFFIXES = (".html", ".htm", ".mhtml", ".mht", ".txt")

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def find_pages(paths: Iterable[Path]) -> list[Path]:
    """Expand files and folders (searched recursively) into a sorted list of page files."""
    found: set[Path] = set()
    for p in paths:
        if p.is_dir():
            found.update(f for f in p.rglob("*") if f.suffix.lower() in PAGE_SUFFIXES)
        elif p.is_file():
            found.add(p)
        else:
            raise FileNotFoundError(f"{p} does not exist")
    return sorted(found)


def read_page(path: Path) -> str:
    """Return the text of a saved page, decoding MHTML archives."""
    data = path.read_bytes()
    if path.suffix.lower() not in (".mhtml", ".mht"):
        return data.decode("utf-8", errors="replace")

    # MHTML is a MIME message; its parts are quoted-printable/base64 encoded,
    # so "@" may be stored as "=40". Decode every text part.
    msg = email.message_from_bytes(data, policy=email.policy.default)
    parts: list[str] = []
    for part in msg.walk():
        if part.get_content_type() in ("text/html", "text/plain"):
            try:
                parts.append(part.get_content())
            except (LookupError, ValueError):
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    parts.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(parts)


def google_query(page: str) -> str | None:
    """The search query of a saved Google results page, from its <title>, if it is one."""
    m = _TITLE_RE.search(page)
    if not m:
        return None
    title = html.unescape(" ".join(m.group(1).split()))
    query, sep, site = title.rpartition(" - ")
    if sep and "google" in site.lower() and query:
        return query
    return None
