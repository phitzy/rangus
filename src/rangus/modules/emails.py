"""
Email discovery via passive search dorks.

Primary approach:
  - Build high-signal dorks
  - Query DuckDuckGo HTML (more scraper-friendly than Google for light use)
  - Detect bot challenges / unexpected pages instead of treating them as "no results"
  - Extract and filter emails belonging to the target domain
"""

from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import Optional

from rich.console import Console

from rangus.core.models import EmailResult
from rangus.utils.dorks import build_email_dorks
from rangus.utils.email_extract import extract_emails, belongs_to_domain
from rangus.utils.http import fetch_text
from rangus.utils.rate_limit import polite_delay

# Progress goes to stderr so results on stdout can be piped cleanly.
console = Console(stderr=True)


class SearchBlockedError(RuntimeError):
    """The search engine served a bot challenge instead of results."""


class UnexpectedPageError(RuntimeError):
    """The page does not look like a DuckDuckGo results page."""


# Text that appears on DuckDuckGo's bot-challenge page.
_BLOCK_MARKERS = (
    "anomaly-modal",
    "bots use duckduckgo",
    "challenge-form",
    "anomaly.js",
)
# Text that appears on a normal results page (with or without hits).
_RESULT_MARKERS = ("result__snippet", "result__body", "result__a")
_NO_RESULTS_MARKERS = ("no-results", "no results.")


def check_page(page: str) -> None:
    """
    Raise if `page` is not a usable DuckDuckGo results page.

    SearchBlockedError    – bot challenge / rate limiting
    UnexpectedPageError   – no results markup and no "no results" message
    """
    lowered = page.lower()
    if any(m in lowered for m in _BLOCK_MARKERS):
        raise SearchBlockedError(
            "DuckDuckGo served a bot challenge (rate-limited or blocked)"
        )
    if any(m in lowered for m in _RESULT_MARKERS):
        return
    if any(m in lowered for m in _NO_RESULTS_MARKERS):
        return
    raise UnexpectedPageError("Unexpected page layout – no search results found on the page")


def _search_duckduckgo(query: str) -> str:
    """Fetch DuckDuckGo HTML results for a query. Returns page text."""
    params = urllib.parse.urlencode({"q": query})
    url = f"https://html.duckduckgo.com/html/?{params}"
    return fetch_text(url, retries=2)


def _save_debug_page(debug_dir: Path, index: int, dork: str, page: str) -> Path:
    debug_dir.mkdir(parents=True, exist_ok=True)
    path = debug_dir / f"dork_{index:02d}.html"
    path.write_text(f"<!-- dork: {dork} -->\n{page}", encoding="utf-8")
    return path


def run(
    domain: str,
    limit: int = 50,
    max_dorks: Optional[int] = None,
    verbose: bool = True,
    debug_dir: Optional[Path] = None,
) -> list[EmailResult]:
    """
    Discover emails related to `domain` using passive search dorks.

    Returns a deduplicated list of EmailResult objects.

    If the search engine blocks the run before anything is found,
    SearchBlockedError is raised so callers don't report a false "no results".
    If it blocks after some emails were found, the partial results are returned
    and a warning is printed.

    When `debug_dir` is set, every raw results page is saved there.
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
                console.print(f"    [yellow]request failed: {exc}[/yellow]")
            polite_delay()
            continue

        if debug_dir is not None:
            saved = _save_debug_page(debug_dir, i, dork, page)
            if verbose:
                console.print(f"    [dim]saved raw page → {saved}[/dim]")

        try:
            check_page(page)
        except SearchBlockedError as exc:
            # Further queries will almost certainly be blocked too, so stop here.
            if not results:
                raise
            console.print(
                f"    [bold yellow]{exc} – stopping early with "
                f"{len(results)} email(s) found so far[/bold yellow]"
            )
            break
        except UnexpectedPageError as exc:
            if verbose:
                console.print(f"    [yellow]{exc} (use --debug to inspect)[/yellow]")
            polite_delay()
            continue

        emails = extract_emails(page)
        matching = [e for e in emails if belongs_to_domain(e, domain)]
        new_count = 0
        for email in matching:
            if email in seen:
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
            summary = (
                f"found {len(emails)}, {len(matching)} on {domain}, "
                f"+{new_count} new (total {len(results)})"
            )
            style = "green" if new_count else "dim"
            console.print(f"    [{style}]{summary}[/{style}]")

        polite_delay()

    if verbose:
        console.print(f"[dim]Finished with {len(results)} unique emails[/dim]\n")

    return results


def list_dorks(domain: str) -> list[str]:
    """Return the dork list without executing any searches."""
    return build_email_dorks(domain)