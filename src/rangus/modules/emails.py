"""
Email discovery via passive search dorks.

Primary approach:
  - Build high-signal dorks
  - Query DuckDuckGo HTML (more scraper-friendly than Google for light use)
  - Extract and filter emails belonging to the target domain
"""

from __future__ import annotations

import urllib.parse
from typing import Optional

from rich.console import Console

from rangus.core.models import EmailResult
from rangus.utils.dorks import build_email_dorks
from rangus.utils.email_extract import extract_emails, belongs_to_domain
from rangus.utils.http import fetch_text
from rangus.utils.rate_limit import polite_delay

console = Console()


def _search_duckduckgo(query: str) -> str:
    """Fetch DuckDuckGo HTML results for a query. Returns page text."""
    params = urllib.parse.urlencode({"q": query})
    url = f"https://html.duckduckgo.com/html/?{params}"
    return fetch_text(url, retries=2)


def run(
    domain: str,
    limit: int = 50,
    max_dorks: Optional[int] = None,
    verbose: bool = True,
) -> list[EmailResult]:
    """
    Discover emails related to `domain` using passive search dorks.

    Returns a deduplicated list of EmailResult objects.
    """
    domain = domain.lower().strip()
    if not domain or "." not in domain:
        raise ValueError(f"Invalid domain: {domain}")

    dorks = build_email_dorks(domain)
    if max_dorks:
        dorks = dorks[:max_dorks]

    if verbose:
        console.print(f"[bold]Email dorks for {domain}[/bold] ({len(dorks)} queries)")

    seen: set[str] = set()
    results: list[EmailResult] = []

    for i, dork in enumerate(dorks, 1):
        if len(results) >= limit:
            break

        if verbose:
            # Truncate long dorks for readability
            display = dork if len(dork) <= 70 else dork[:67] + "..."
            console.print(f"  [dim]• [{i}/{len(dorks)}] {display}[/dim]")

        try:
            page = _search_duckduckgo(dork)
        except Exception as exc:
            if verbose:
                console.print(f"    [yellow]failed: {exc}[/yellow]")
            polite_delay()
            continue

        emails = extract_emails(page)
        new_count = 0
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
            new_count += 1
            if len(results) >= limit:
                break

        if verbose:
            if new_count:
                console.print(f"    [green]+{new_count} email(s)[/green]  (total {len(results)})")
            else:
                console.print("    [dim]no new emails[/dim]")

        polite_delay()

    if verbose:
        console.print(f"[dim]Finished with {len(results)} unique emails[/dim]\n")

    return results


def list_dorks(domain: str) -> list[str]:
    """Return the dork list without executing any searches."""
    return build_email_dorks(domain)
