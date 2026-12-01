"""
Email discovery via passive search dorks.

Primary approach:
  - Build high-signal dorks
  - Query DuckDuckGo HTML (more scraper-friendly than Google for light use)
  - Extract and filter emails belonging to the target domain

Google is intentionally not scraped by default (heavy anti-bot measures).
The generated dorks can still be used manually in a browser.
"""

from __future__ import annotations

import urllib.parse
from typing import Optional

from rangus.core.models import EmailResult
from rangus.core.config import settings
from rangus.utils.dorks import build_email_dorks
from rangus.utils.email_extract import extract_emails, belongs_to_domain
from rangus.utils.http import fetch_text
from rangus.utils.rate_limit import polite_delay


def _search_duckduckgo(query: str) -> str:
    """Fetch DuckDuckGo HTML results for a query. Returns page text."""
    # html.duckduckgo.com is the scraper-oriented endpoint
    params = urllib.parse.urlencode({"q": query})
    url = f"https://html.duckduckgo.com/html/?{params}"
    return fetch_text(url, retries=2)


def run(domain: str, limit: int = 50, max_dorks: Optional[int] = None) -> list[EmailResult]:
    """
    Discover emails related to `domain` using passive search dorks.

    Returns a deduplicated list of EmailResult objects (most useful first).
    """
    domain = domain.lower().strip()
    if not domain or "." not in domain:
        raise ValueError(f"Invalid domain: {domain}")

    dorks = build_email_dorks(domain)
    if max_dorks:
        dorks = dorks[:max_dorks]

    seen: set[str] = set()
    results: list[EmailResult] = []

    for dork in dorks:
        if len(results) >= limit:
            break

        try:
            page = _search_duckduckgo(dork)
        except Exception:
            # One failed dork should not kill the whole run
            polite_delay()
            continue

        emails = extract_emails(page)
        for email in emails:
            if email in seen:
                continue
            if not belongs_to_domain(email, domain):
                continue

            seen.add(email)
            results.append(
                EmailResult(
                    email=email,
                    source="duckduckgo",
                    dork=dork,
                    url=None,
                )
            )
            if len(results) >= limit:
                break

        polite_delay()

    return results


def list_dorks(domain: str) -> list[str]:
    """Return the dork list without executing any searches (useful for manual use)."""
    return build_email_dorks(domain)
