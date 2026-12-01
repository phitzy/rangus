"""
Passive subdomain discovery.

Sources (no API keys required):
  1. Certificate Transparency via crt.sh
  2. HackerTarget hostsearch (free, lightweight)

Results are deduplicated across sources.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console

from rangus.core.models import SubdomainResult
from rangus.utils.http import fetch_json, fetch_text

# Progress goes to stderr so results on stdout can be piped cleanly.
console = Console(stderr=True)


def _normalize_name(name: str) -> str:
    """Clean a single hostname."""
    name = name.strip().lower()
    if name.startswith("*."):
        name = name[2:]
    name = name.rstrip(".")
    return name


def _is_valid_subdomain(name: str, domain: str) -> bool:
    """Return True if the name belongs to the target domain."""
    if not name or " " in name or name.startswith("."):
        return False
    return name == domain or name.endswith("." + domain)


def _from_crtsh(domain: str, verbose: bool = False) -> list[str]:
    """Query crt.sh Certificate Transparency logs."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    if verbose:
        console.print("  [dim]• Querying crt.sh ...[/dim]")
    try:
        data = fetch_json(url, retries=3)
    except Exception as exc:
        if verbose:
            console.print(f"  [yellow]• crt.sh failed: {exc}[/yellow]")
        return []

    if not isinstance(data, list):
        if verbose:
            console.print("  [yellow]• crt.sh returned no usable data[/yellow]")
        return []

    names: set[str] = set()
    for entry in data:
        raw = entry.get("name_value") or ""
        for part in re.split(r"[\n\s,]+", raw):
            name = _normalize_name(part)
            if name and _is_valid_subdomain(name, domain):
                names.add(name)

    if verbose:
        console.print(f"  [green]• crt.sh → {len(names)} names[/green]")
    return sorted(names)


def _from_hackertarget(domain: str, verbose: bool = False) -> list[str]:
    """Query HackerTarget hostsearch."""
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    if verbose:
        console.print("  [dim]• Querying HackerTarget ...[/dim]")
    try:
        text = fetch_text(url, retries=2)
    except Exception as exc:
        if verbose:
            console.print(f"  [yellow]• HackerTarget failed: {exc}[/yellow]")
        return []

    if "error" in text.lower() or "api count exceeded" in text.lower():
        if verbose:
            console.print("  [yellow]• HackerTarget rate-limited or error[/yellow]")
        return []

    names: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        host = line.split(",", 1)[0]
        name = _normalize_name(host)
        if name and _is_valid_subdomain(name, domain):
            names.add(name)

    if verbose:
        console.print(f"  [green]• HackerTarget → {len(names)} names[/green]")
    return sorted(names)


def run(domain: str, verbose: bool = True) -> list[SubdomainResult]:
    """
    Discover subdomains of `domain` using multiple passive sources.

    Returns a deduplicated, sorted list of SubdomainResult objects.
    """
    domain = domain.lower().strip()
    if not domain or "." not in domain:
        raise ValueError(f"Invalid domain: {domain}")

    if verbose:
        console.print(f"[bold]Subdomain sources for {domain}[/bold]")

    source_results: dict[str, list[str]] = {}

    # Run sequentially when verbose so the user can follow progress cleanly.
    # Parallel is fine when quiet.
    if verbose:
        source_results["crt.sh"] = _from_crtsh(domain, verbose=True)
        source_results["hackertarget"] = _from_hackertarget(domain, verbose=True)
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {
                pool.submit(_from_crtsh, domain, False): "crt.sh",
                pool.submit(_from_hackertarget, domain, False): "hackertarget",
            }
            for future in as_completed(futures):
                source = futures[future]
                try:
                    source_results[source] = future.result()
                except Exception:
                    source_results[source] = []

    seen: dict[str, str] = {}
    for source, names in source_results.items():
        for name in names:
            if name not in seen:
                seen[name] = source

    results = [
        SubdomainResult(subdomain=name, source=source)
        for name, source in sorted(seen.items())
    ]

    if verbose:
        console.print(f"[dim]Merged unique subdomains: {len(results)}[/dim]\n")

    return results