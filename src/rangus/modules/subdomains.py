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

from rangus.core.models import SubdomainResult
from rangus.utils.http import fetch_json, fetch_text


def _normalize_name(name: str) -> str:
    """Clean a single hostname."""
    name = name.strip().lower()
    if name.startswith("*."):
        name = name[2:]
    # Remove trailing dots
    name = name.rstrip(".")
    return name


def _is_valid_subdomain(name: str, domain: str) -> bool:
    """Return True if the name belongs to the target domain."""
    if not name or " " in name or name.startswith("."):
        return False
    return name == domain or name.endswith("." + domain)


def _from_crtsh(domain: str) -> list[str]:
    """Query crt.sh Certificate Transparency logs."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        data = fetch_json(url, retries=3)
    except Exception:
        # crt.sh is often flaky – fail soft so other sources can still run
        return []

    if not isinstance(data, list):
        return []

    names: set[str] = set()
    for entry in data:
        raw = entry.get("name_value") or ""
        for part in re.split(r"[\n\s,]+", raw):
            name = _normalize_name(part)
            if name and _is_valid_subdomain(name, domain):
                names.add(name)
    return sorted(names)


def _from_hackertarget(domain: str) -> list[str]:
    """
    Query HackerTarget hostsearch.
    Returns lines of the form: subdomain,ip
    """
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        text = fetch_text(url, retries=2)
    except Exception:
        return []

    # API returns an error message as plain text when rate-limited or invalid
    if "error" in text.lower() or "api count exceeded" in text.lower():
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
    return sorted(names)


def run(domain: str) -> list[SubdomainResult]:
    """
    Discover subdomains of `domain` using multiple passive sources.

    Returns a deduplicated, sorted list of SubdomainResult objects.
    """
    domain = domain.lower().strip()
    if not domain or "." not in domain:
        raise ValueError(f"Invalid domain: {domain}")

    # Run sources in parallel so a slow/failing crt.sh doesn't block everything
    source_results: dict[str, list[str]] = {}

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {
            pool.submit(_from_crtsh, domain): "crt.sh",
            pool.submit(_from_hackertarget, domain): "hackertarget",
        }
        for future in as_completed(futures):
            source = futures[future]
            try:
                source_results[source] = future.result()
            except Exception:
                source_results[source] = []

    # Merge & deduplicate while remembering which source found each name
    seen: dict[str, str] = {}  # subdomain -> first source that found it
    for source, names in source_results.items():
        for name in names:
            if name not in seen:
                seen[name] = source

    results = [
        SubdomainResult(subdomain=name, source=source)
        for name, source in sorted(seen.items())
    ]
    return results
