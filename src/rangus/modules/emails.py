"""
Passive email discovery.

Automatic sources, in the order they are credited:
  1. certs       – email identities on Certificate Transparency certificates (crt.sh)
  2. wayback     – archived copies of contact/about/team pages and security.txt
                   (fetched from the Wayback Machine, never from the target)
  3. hunter      – Hunter.io Domain Search; only runs if an API key is set
                   (`rangus keys set hunter`)
  4. duckduckgo  – search dorks against DuckDuckGo HTML; often blocked by a
                   CAPTCHA, so it runs last and only if the limit isn't reached

Manual Google dorking: `rangus emails DOMAIN --show-dorks` prints Google links;
save the result pages in your browser and extract them with `--import`
(see `from_saved_pages`).
"""

from __future__ import annotations

import re
import threading
import urllib.parse
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rich.console import Console
from rich.markup import escape

from rangus.core import keys
from rangus.core.models import EmailResult
from rangus.modules import subdomains
from rangus.utils.domain import normalize_domain
from rangus.utils.dorks import GOOGLE_EMAIL_DORKS, build_email_dorks
from rangus.utils.email_extract import belongs_to_domain, extract_emails
from rangus.utils.http import HTTPError, fetch, fetch_json, fetch_text
from rangus.utils.rate_limit import polite_delay
from rangus.utils.saved_pages import find_pages, google_query, read_page

# Progress goes to stderr so results on stdout can be piped cleanly.
console = Console(stderr=True)

SOURCES = ("certs", "wayback", "hunter", "duckduckgo")


class SearchBlockedError(RuntimeError):
    """The search engine served a bot challenge instead of results."""


class UnexpectedPageError(RuntimeError):
    """The page does not look like a DuckDuckGo results page."""


class _Collector:
    """Unique emails in first-found order, up to `limit`."""

    def __init__(self, domain: str, limit: int) -> None:
        self.domain = domain
        self.limit = limit
        self.results: list[EmailResult] = []
        self._seen: set[str] = set()

    @property
    def full(self) -> bool:
        return len(self.results) >= self.limit

    def add_from(
        self, text: str, source: str, dork: str | None = None, url: str | None = None
    ) -> tuple[int, int, int]:
        """
        Extract emails from `text` and keep new ones on the target domain.
        Returns (found, on_domain, newly_added).
        """
        found = extract_emails(text)
        matching = [e for e in found if belongs_to_domain(e, self.domain)]
        added = 0
        for email in matching:
            if self.full:
                break
            if email not in self._seen:
                self._seen.add(email)
                self.results.append(EmailResult(email=email, source=source, dork=dork, url=url))
                added += 1
        return len(found), len(matching), added


# --- Source: certificate transparency ------------------------------------------------


# A page source returns (text, url) pairs to extract emails from.
_Pages = list[tuple[str, str]]


def _from_certs(domain: str) -> _Pages:
    """
    Email addresses on CT certificates (S/MIME and similar). Reuses the crt.sh
    download the subdomain module makes, so `recon` fetches it only once.
    """
    emails = [i for i in subdomains.crtsh_identities(domain) if "@" in i]
    return [("\n".join(emails), f"https://crt.sh/?q=%25.{domain}")]


# --- Source: Wayback Machine ---------------------------------------------------------

# Pages that most often list addresses. Wayback ignores "www." and trailing
# slashes when matching, so one form of each is enough.
WAYBACK_PATHS = (
    "",
    "contact",
    "contact-us",
    "contactus",
    "about",
    "about-us",
    "team",
    "our-team",
    "staff",
    "people",
    "leadership",
    "imprint",
    "impressum",
    "privacy",
    "privacy-policy",
    "legal",
    "press",
    "media",
    "support",
    "careers",
    ".well-known/security.txt",
    "security.txt",
)
_WAYBACK_WORKERS = 3  # archive.org rate-limits (429) bursts of parallel requests
# Give up on the remaining pages after this many failures in a row: the archive
# is most likely down, and every further request would wait out its own retries.
_WAYBACK_MAX_CONSECUTIVE_FAILURES = 3
_CDX_TIMEOUT = 20.0  # the index lookup is one small query; don't wait the full default


def _surt_host(domain: str) -> str:
    """The host part of a CDX urlkey: "www.Example.com" -> "com,example"."""
    labels = domain.lower().split(".")
    if labels[0] == "www":
        labels = labels[1:]
    return ",".join(reversed(labels))


def _archived_paths(domain: str) -> list[str]:
    """
    The WAYBACK_PATHS that have at least one capture, from a single CDX index
    query, in WAYBACK_PATHS order. Raises HTTPError if the index can't be reached.
    """
    host = _surt_host(domain)
    by_key = {f"{host})/{p}".lower().rstrip("/"): p for p in WAYBACK_PATHS}
    # The regex matches the whole urlkey (anchored, so it works whether the
    # server uses find or matches), optionally with a trailing slash.
    alternatives = "|".join(re.escape(p.lower()) for p in WAYBACK_PATHS)
    params = urllib.parse.urlencode(
        [
            ("url", f"{domain}/"),
            ("matchType", "prefix"),
            ("fl", "urlkey"),
            ("collapse", "urlkey"),
            ("filter", f"urlkey:^{re.escape(host)}\\)/({alternatives})/?$"),
            ("filter", "!statuscode:[45].."),  # only ever captured as an error page
        ]
    )
    text = fetch(
        f"https://web.archive.org/cdx/search/cdx?{params}", retries=2, timeout=_CDX_TIMEOUT
    ).text
    found = {by_key.get(line.strip().rstrip("/")) for line in text.splitlines()}
    return [p for p in WAYBACK_PATHS if p in found]


def _wayback_snapshot(domain: str, path: str, retries: int = 3) -> tuple[str, str] | None:
    """(page text, snapshot URL) of the newest capture, or None if never archived."""
    # "3" as the timestamp means "closest to the far future", i.e. the newest
    # capture; "id_" returns the original page without the Wayback toolbar.
    try:
        resp = fetch(f"https://web.archive.org/web/3id_/https://{domain}/{path}", retries=retries)
    except HTTPError as exc:
        if exc.status in (403, 404):  # never archived / excluded from the archive
            return None
        raise
    content_type = resp.headers.get("content-type", "")
    if content_type and not content_type.startswith(("text/", "application/xhtml")):
        return None  # e.g. a PDF or image; not parsed
    return resp.text, str(resp.url)


class _Skipped(Exception):
    """A Wayback page not fetched because the archive looked down."""


def _from_wayback(domain: str) -> _Pages:
    """
    Archived contact-type pages, newest capture of each. Raises if the archive is down.

    One CDX index query first finds which paths were ever archived, so only those
    are fetched. If the index is unavailable, every path is tried, one attempt
    each; either way the run stops after a few failures in a row.
    """
    try:
        paths = _archived_paths(domain)
        retries = 3
    except HTTPError as exc:
        console.print(
            f"  [yellow]• Wayback index lookup failed ({escape(str(exc))}); "
            "trying each page directly[/yellow]"
        )
        paths, retries = list(WAYBACK_PATHS), 1  # the archive is already struggling
    if not paths:
        return []

    lock = threading.Lock()
    streak = 0  # failures in a row, in completion order
    stop = threading.Event()

    def get(path: str) -> tuple[str, str] | None:
        nonlocal streak
        if stop.is_set():
            raise _Skipped
        try:
            snap = _wayback_snapshot(domain, path, retries)
        except Exception:
            with lock:
                streak += 1
                if streak >= _WAYBACK_MAX_CONSECUTIVE_FAILURES:
                    stop.set()
            raise
        with lock:
            streak = 0
        return snap

    pages: _Pages = []
    errors: list[Exception] = []
    skipped = 0
    with ThreadPoolExecutor(max_workers=_WAYBACK_WORKERS) as pool:
        futures = [pool.submit(get, p) for p in paths]
        for future in futures:  # in path order, so results are stable
            try:
                snap = future.result()
            except _Skipped:
                skipped += 1
                continue
            except Exception as exc:
                errors.append(exc)
                continue
            if snap:
                pages.append(snap)

    if errors and not pages and (skipped or len(errors) == len(paths)):
        raise RuntimeError(f"Wayback Machine unavailable: {errors[0]}")
    if errors:
        # Partial results are still useful, but say what was missed.
        console.print(
            f"  [yellow]• Wayback: {len(errors) + skipped} of {len(paths)} pages skipped "
            f"({escape(str(errors[0]))})[/yellow]"
        )
    return pages


# --- Source: DuckDuckGo --------------------------------------------------------------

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
        raise SearchBlockedError("DuckDuckGo served a bot challenge (rate-limited or blocked)")
    if any(m in lowered for m in _RESULT_MARKERS):
        return
    if any(m in lowered for m in _NO_RESULTS_MARKERS):
        return
    raise UnexpectedPageError("Unexpected page layout – no search results found on the page")


def _search_duckduckgo(query: str) -> str:
    """Fetch DuckDuckGo HTML results for a query. Returns page text."""
    params = urllib.parse.urlencode({"q": query})
    return fetch_text(f"https://html.duckduckgo.com/html/?{params}", retries=2)


def _save_debug_page(debug_dir: Path, index: int, dork: str, page: str) -> Path:
    debug_dir.mkdir(parents=True, exist_ok=True)
    path = debug_dir / f"dork_{index:02d}.html"
    path.write_text(f"<!-- dork: {dork} -->\n{page}", encoding="utf-8")
    return path


def _run_duckduckgo(
    collector: _Collector,
    max_dorks: int | None,
    verbose: bool,
    debug_dir: Path | None,
) -> None:
    """
    Run the dorks until the limit is reached. Raises SearchBlockedError if
    DuckDuckGo blocks before this source found anything; a later block just
    stops it early.
    """
    dorks = build_email_dorks(collector.domain)
    if max_dorks is not None:
        dorks = dorks[:max_dorks]
    found_before = len(collector.results)

    for i, dork in enumerate(dorks, 1):
        if collector.full:
            break
        if i > 1:
            polite_delay()  # between requests only, never after the last one

        if verbose:
            display = dork if len(dork) <= 70 else dork[:67] + "..."
            console.print(f"    [dim][{i}/{len(dorks)}] {escape(display)}[/dim]")

        try:
            page = _search_duckduckgo(dork)
        except Exception as exc:
            if verbose:
                console.print(f"      [yellow]request failed: {escape(str(exc))}[/yellow]")
            continue

        if debug_dir is not None:
            saved = _save_debug_page(debug_dir, i, dork, page)
            if verbose:
                console.print(f"      [dim]saved raw page → {escape(str(saved))}[/dim]")

        try:
            check_page(page)
        except SearchBlockedError as exc:
            # Further queries will almost certainly be blocked too, so stop here.
            if len(collector.results) == found_before:
                raise
            console.print(f"      [yellow]{exc} – stopping DuckDuckGo early[/yellow]")
            return
        except UnexpectedPageError as exc:
            if verbose:
                console.print(f"      [yellow]{exc} (use --debug to inspect)[/yellow]")
            continue

        found, matching, added = collector.add_from(page, "duckduckgo", dork=dork)
        if verbose:
            style = "green" if added else "dim"
            console.print(
                f"      [{style}]found {found}, {matching} on {collector.domain}, "
                f"+{added} new (total {len(collector.results)})[/{style}]"
            )


# --- Source: Hunter.io (API key) -------------------------------------------------------


def _hunter_url(domain: str, limit: int) -> str:
    return "https://api.hunter.io/v2/domain-search?" + urllib.parse.urlencode(
        {"domain": domain, "limit": limit}
    )


def _from_hunter(domain: str) -> _Pages:
    """Hunter.io Domain Search. One search per run (free plans get ~25-50 a month)."""
    key = keys.get_key("hunter")
    if not key:
        raise RuntimeError("no API key (rangus keys set hunter)")
    headers = {"X-API-KEY": key}  # header, so the key never appears in a URL
    try:
        data = fetch_json(_hunter_url(domain, 100), retries=1, headers=headers)
    except HTTPError as exc:
        if exc.status != 400:
            raise
        # Free plans may fetch at most 10 results per search ("pagination_error").
        data = fetch_json(_hunter_url(domain, 10), retries=1, headers=headers)

    found = data.get("data", {}).get("emails") if isinstance(data, dict) else None
    if not isinstance(found, list):
        raise RuntimeError("Hunter.io returned no usable data")
    pages: _Pages = []
    for item in found:
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            continue
        sources = item.get("sources") or []
        uri = next(
            (s["uri"] for s in sources if isinstance(s, dict) and isinstance(s.get("uri"), str)),
            f"https://hunter.io/search/{domain}",
        )
        pages.append((item["value"], uri))
    return pages


# --- Running ---------------------------------------------------------------------------

_PageSource = Callable[[str], _Pages]
_PAGE_SOURCES: dict[str, tuple[str, _PageSource]] = {
    "certs": ("Certificate Transparency (crt.sh)", _from_certs),
    "wayback": ("Wayback Machine archived pages", _from_wayback),
    "hunter": ("Hunter.io", _from_hunter),
}
# Sources that only run when an API key is configured (keys.SERVICES name).
KEYED_SOURCES = {"hunter": "hunter"}


def missing_keys(sources: Iterable[str]) -> list[str]:
    """Keyed sources among `sources` that have no API key configured."""
    return [s for s in sources if s in KEYED_SOURCES and not keys.get_key(KEYED_SOURCES[s])]


def _fetch_pages(name: str, domain: str, verbose: bool) -> _Pages | Exception:
    label, fn = _PAGE_SOURCES[name]
    try:
        return fn(domain)
    except Exception as exc:
        if verbose:
            console.print(f"  [yellow]• {label} failed: {escape(str(exc))}[/yellow]")
        return exc


def run(
    domain: str,
    limit: int = 50,
    max_dorks: int | None = None,
    verbose: bool = True,
    debug_dir: Path | None = None,
    sources: Iterable[str] = SOURCES,
) -> list[EmailResult]:
    """
    Discover emails for `domain` from the chosen passive sources.

    Returns a deduplicated list of EmailResult objects; when two sources find
    the same address, the earlier one in SOURCES is credited.

    Raises SearchBlockedError if nothing was found and DuckDuckGo was blocked
    (so callers don't report a false "no results"), or RuntimeError if every
    source failed. `debug_dir` saves each raw DuckDuckGo page.
    """
    domain = normalize_domain(domain)
    requested = [s for s in SOURCES if s in set(sources)]
    if not requested:
        raise ValueError(f"no email sources selected (choose from {', '.join(SOURCES)})")
    no_key = missing_keys(requested)
    wanted = [s for s in requested if s not in no_key]
    if not wanted:
        raise ValueError(f"{', '.join(no_key)} needs an API key (see: rangus keys list)")
    collector = _Collector(domain, limit)
    failures: dict[str, Exception] = {}

    if verbose:
        console.print(f"[bold]Email sources for {domain}[/bold]")
        if no_key:
            console.print(
                f"  [dim]• No API key for: {', '.join(no_key)} "
                "(optional – see: rangus keys list)[/dim]"
            )

    # certs and wayback hit different hosts and are mostly waiting, so fetch them
    # together; results are then added in the fixed SOURCES order.
    page_sources = [s for s in wanted if s in _PAGE_SOURCES]
    if verbose:
        for name in page_sources:
            console.print(f"  [dim]• Querying {_PAGE_SOURCES[name][0]} ...[/dim]")
    with ThreadPoolExecutor(max_workers=max(1, len(page_sources))) as pool:
        futures = {n: pool.submit(_fetch_pages, n, domain, verbose) for n in page_sources}
    for name in page_sources:
        outcome = futures[name].result()
        if isinstance(outcome, Exception):
            failures[name] = outcome
            continue
        added = sum(collector.add_from(text, name, url=url)[2] for text, url in outcome)
        if verbose:
            console.print(
                f"  [green]• {_PAGE_SOURCES[name][0]} → +{added} new "
                f"(from {len(outcome)} page(s))[/green]"
            )

    if "duckduckgo" in wanted and not collector.full:
        if verbose:
            console.print("  [dim]• DuckDuckGo dorks ...[/dim]")
        try:
            _run_duckduckgo(collector, max_dorks, verbose, debug_dir)
        except SearchBlockedError as exc:
            failures["duckduckgo"] = exc
            console.print(f"  [yellow]• DuckDuckGo: {escape(str(exc))}[/yellow]")

    if not collector.results:
        blocked = failures.get("duckduckgo")
        if isinstance(blocked, SearchBlockedError):
            raise blocked
        if len(failures) == len(wanted):
            raise RuntimeError("all email sources failed: " + "; ".join(
                f"{name}: {exc}" for name, exc in failures.items()
            ))

    if verbose:
        console.print(f"[dim]Finished with {len(collector.results)} unique emails[/dim]\n")
    return collector.results


def from_saved_pages(
    domain: str, paths: Iterable[Path], limit: int = 1000, verbose: bool = True
) -> list[EmailResult]:
    """
    Extract emails from result pages saved in a browser (manual Google dorking).

    Pages whose title shows they are Google results get source "google" and
    the search query as `dork`; anything else gets source "import".
    Raises FileNotFoundError for a path that doesn't exist.
    """
    domain = normalize_domain(domain)
    files = find_pages(paths)
    if not files:
        raise FileNotFoundError("no saved pages found (.html, .htm, .mhtml, .mht, .txt)")

    collector = _Collector(domain, limit)
    for path in files:
        page = read_page(path)
        query = google_query(page)
        found, matching, added = collector.add_from(
            page, "google" if query else "import", dork=query, url=str(path)
        )
        if verbose:
            style = "green" if added else "dim"
            label = f"{path.name}" + (f"  [{query}]" if query else "")
            console.print(
                f"  [{style}]• {escape(label)}: found {found}, {matching} on {domain}, "
                f"+{added} new[/{style}]"
            )
    return collector.results


def list_dorks(domain: str, google: bool = False) -> list[str]:
    """Return the dork list without executing any searches (plus Google-only ones if asked)."""
    return build_email_dorks(normalize_domain(domain), GOOGLE_EMAIL_DORKS if google else None)
