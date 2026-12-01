"""
Passive subdomain discovery.

Sources (no API keys required), queried concurrently:
  1. crt.sh            – Certificate Transparency logs
  2. CertSpotter       – Certificate Transparency (independent of crt.sh)
  3. HackerTarget      – hostsearch (DNS data)
  4. subdomain.center  – aggregated subdomain dataset
  5. urlscan.io        – hosts seen in public website scans

A source that is down or rate-limited is skipped; results are deduplicated
across the rest.
"""

from __future__ import annotations

import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor

from rich.console import Console
from rich.markup import escape

from rangus.core.models import SubdomainResult
from rangus.utils.domain import in_domain, is_hostname, normalize_domain
from rangus.utils.http import fetch_json, fetch_text

# Progress goes to stderr so results on stdout can be piped cleanly.
console = Console(stderr=True)

_SPLIT_RE = re.compile(r"[\s,]+")


class SourceError(RuntimeError):
    """A source could not be queried (as opposed to returning no names)."""


def _normalize_name(name: str) -> str:
    """Clean a single hostname."""
    return name.strip().lower().removeprefix("*.").rstrip(".")


def _is_valid_subdomain(name: str, domain: str) -> bool:
    """Return True if the name is a hostname belonging to the target domain."""
    return is_hostname(name) and in_domain(name, domain)


def _collect(raw_names: Iterable[str], domain: str) -> set[str]:
    """Normalize raw names and keep those that belong to `domain`."""
    names = (_normalize_name(n) for n in raw_names)
    return {n for n in names if _is_valid_subdomain(n, domain)}


# crt.sh is slow for big domains (20-60 s seen), so it gets a longer timeout.
# Its answer also holds the email identities the emails module uses, so a
# successful answer is cached briefly and `recon` only downloads it once.
_CRTSH_TIMEOUT = 90.0
_CRTSH_TTL = 600.0
_crtsh_cache: dict[str, tuple[float, list[str]]] = {}
_crtsh_lock = threading.Lock()


def crtsh_identities(domain: str) -> list[str]:
    """
    Every identity (DNS name or email address) on crt.sh certificates for
    `domain` and its subdomains, as raw strings. Cached for a few minutes.
    Raises on failure (failures are never cached).
    """
    with _crtsh_lock:
        hit = _crtsh_cache.get(domain)
        if hit and time.monotonic() - hit[0] < _CRTSH_TTL:
            return hit[1]

    data = fetch_json(
        f"https://crt.sh/?q=%.{domain}&output=json", retries=3, timeout=_CRTSH_TIMEOUT
    )
    if not isinstance(data, list):
        raise SourceError("returned no usable data")
    identities: list[str] = []
    for entry in data:
        raw = entry.get("name_value") if isinstance(entry, dict) else None
        if isinstance(raw, str):
            identities.extend(p for p in _SPLIT_RE.split(raw) if p)

    with _crtsh_lock:
        _crtsh_cache[domain] = (time.monotonic(), identities)
    return identities


def _from_crtsh(domain: str) -> set[str]:
    """Query crt.sh Certificate Transparency logs."""
    return _collect(crtsh_identities(domain), domain)


def _from_hackertarget(domain: str) -> set[str]:
    """Query HackerTarget hostsearch (one `host,ip` per line)."""
    text = fetch_text(f"https://api.hackertarget.com/hostsearch/?q={domain}", retries=2)

    # Errors are a single plain message with no comma. Only that first line is
    # checked, so a host such as errors.example.com isn't mistaken for one.
    first = text.lstrip().split("\n", 1)[0].lower()
    if "," not in first and first.startswith(("error", "api count exceeded")):
        raise SourceError("rate-limited or error")

    return _collect(
        (line.split(",", 1)[0] for line in text.splitlines() if "," in line), domain
    )


# CertSpotter allows only a few anonymous requests per hour; each page is one.
_CERTSPOTTER_MAX_PAGES = 3


def _from_certspotter(domain: str) -> set[str]:
    """Query CertSpotter's CT issuances API (paged by the last issuance id)."""
    base = (
        "https://api.certspotter.com/v1/issuances?"
        + urllib.parse.urlencode(
            {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        )
    )
    names: set[str] = set()
    after = ""
    for _ in range(_CERTSPOTTER_MAX_PAGES):
        data = fetch_json(base + (f"&after={after}" if after else ""), retries=1)
        if not isinstance(data, list):
            raise SourceError("returned no usable data")
        entries = [e for e in data if isinstance(e, dict)]
        names |= _collect(
            (n for e in entries for n in e.get("dns_names") or () if isinstance(n, str)),
            domain,
        )
        if len(data) < 100 or not entries:  # a short page is the last one
            break
        after = str(entries[-1].get("id", ""))
        if not after:
            break
    return names


def _from_subdomain_center(domain: str) -> set[str]:
    """Query subdomain.center (a JSON list of hostnames)."""
    data = fetch_json(f"https://api.subdomain.center/?domain={domain}", retries=2)
    if not isinstance(data, list):
        raise SourceError("returned no usable data")
    return _collect((n for n in data if isinstance(n, str)), domain)


def _from_urlscan(domain: str) -> set[str]:
    """Query urlscan.io search for public scans of the domain and its subdomains."""
    data = fetch_json(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100", retries=2)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise SourceError("returned no usable data")

    def raw_names() -> Iterable[str]:
        # Results also include other sites that merely link to the target;
        # _collect() drops those.
        for result in data["results"]:
            if not isinstance(result, dict):
                continue
            for section in ("task", "page"):
                host = (result.get(section) or {}).get("domain")
                if isinstance(host, str):
                    yield host

    return _collect(raw_names(), domain)


# Fixed order: when two sources find the same name, the earlier one is credited.
_SOURCES: tuple[tuple[str, str, Callable[[str], set[str]]], ...] = (
    ("crt.sh", "crt.sh", _from_crtsh),
    ("certspotter", "CertSpotter", _from_certspotter),
    ("hackertarget", "HackerTarget", _from_hackertarget),
    ("subdomain.center", "subdomain.center", _from_subdomain_center),
    ("urlscan", "urlscan.io", _from_urlscan),
)
SOURCE_LABELS = tuple(label for _, label, _fn in _SOURCES)


def _query(label: str, fn: Callable[[str], set[str]], domain: str, verbose: bool) -> set[str] | None:
    """Run one source; return its names, or None if it failed."""
    try:
        names = fn(domain)
    except Exception as exc:
        if verbose:
            console.print(f"  [yellow]• {label} failed: {escape(str(exc))}[/yellow]")
        return None
    if verbose:
        console.print(f"  [green]• {label} → {len(names)} names[/green]")
    return names


def run(domain: str, verbose: bool = True) -> list[SubdomainResult]:
    """
    Discover subdomains of `domain` using multiple passive sources.

    Returns a deduplicated, sorted list of SubdomainResult objects.
    Raises RuntimeError if every source failed, so callers can tell an outage
    apart from a domain that genuinely has no known subdomains.
    """
    domain = normalize_domain(domain)

    if verbose:
        console.print(f"[bold]Subdomain sources for {domain}[/bold]")
        for _, label, _fn in _SOURCES:
            console.print(f"  [dim]• Querying {label} ...[/dim]")

    # Sources are independent hosts, so query them concurrently.
    with ThreadPoolExecutor(max_workers=len(_SOURCES)) as pool:
        futures = [
            (source, pool.submit(_query, label, fn, domain, verbose))
            for source, label, fn in _SOURCES
        ]
        source_results = [(source, future.result()) for source, future in futures]

    if all(names is None for _, names in source_results):
        raise RuntimeError("all subdomain sources failed (down or rate-limited)")

    seen: dict[str, str] = {}
    for source, names in source_results:
        for name in names or ():
            seen.setdefault(name, source)

    results = [
        SubdomainResult(subdomain=name, source=source) for name, source in sorted(seen.items())
    ]

    if verbose:
        console.print(f"[dim]Merged unique subdomains: {len(results)}[/dim]\n")

    return results
