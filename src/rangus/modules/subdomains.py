"""
Passive subdomain discovery.

Sources (no API keys required):
  1. Certificate Transparency via crt.sh
  2. HackerTarget hostsearch (free, lightweight)

Results are deduplicated across sources.
"""

from __future__ import annotations

import re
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


def _from_crtsh(domain: str) -> set[str]:
    """Query crt.sh Certificate Transparency logs."""
    data = fetch_json(f"https://crt.sh/?q=%.{domain}&output=json", retries=3)
    if not isinstance(data, list):
        raise SourceError("returned no usable data")

    def raw_names() -> Iterable[str]:
        for entry in data:
            raw = entry.get("name_value") if isinstance(entry, dict) else None
            if isinstance(raw, str):
                yield from _SPLIT_RE.split(raw)

    return _collect(raw_names(), domain)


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


# Fixed order: when two sources find the same name, the earlier one is credited.
_SOURCES: tuple[tuple[str, str, Callable[[str], set[str]]], ...] = (
    ("crt.sh", "crt.sh", _from_crtsh),
    ("hackertarget", "HackerTarget", _from_hackertarget),
)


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
