"""
Passive subdomain discovery.

Sources (no API keys required), queried concurrently:
  1. crt.sh            - Certificate Transparency logs
  2. CertSpotter       - Certificate Transparency (independent of crt.sh)
  3. HackerTarget      - hostsearch (DNS data)
  4. subdomain.center  - aggregated subdomain dataset
  5. urlscan.io        - hosts seen in public website scans

A source that is down or rate-limited is skipped; results are deduplicated
across the rest.
"""

from __future__ import annotations

import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass

from rich.console import Console
from rich.markup import escape

from rangus.core import keys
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
# One retry at most (2 attempts) so a struggling crt.sh can't stall a run;
# a read timeout is never retried (see utils.http._get).
_CRTSH_TIMEOUT = 90.0
_CRTSH_TTL = 600.0
_crtsh_cache: dict[str, tuple[float, list[str]]] = {}
_crtsh_inflight: dict[str, Future[list[str]]] = {}
_crtsh_lock = threading.Lock()  # guards _crtsh_cache and _crtsh_inflight


def _download_crtsh(domain: str) -> list[str]:
    data = fetch_json(
        f"https://crt.sh/?q=%.{domain}&output=json", retries=2, timeout=_CRTSH_TIMEOUT
    )
    if not isinstance(data, list):
        raise SourceError("returned no usable data")
    identities: list[str] = []
    for entry in data:
        raw = entry.get("name_value") if isinstance(entry, dict) else None
        if isinstance(raw, str):
            identities.extend(p for p in _SPLIT_RE.split(raw) if p)
    return identities


def crtsh_identities(domain: str) -> list[str]:
    """
    Every identity (DNS name or email address) on crt.sh certificates for
    `domain` and its subdomains, as raw strings. Cached for a few minutes.
    Raises on failure (failures are never cached).

    Thread-safe: `recon` runs subdomains and emails at the same time, so a
    caller that arrives while a download is in flight waits for it and gets
    the same answer (or the same error) instead of downloading again.
    """
    with _crtsh_lock:
        hit = _crtsh_cache.get(domain)
        if hit and time.monotonic() - hit[0] < _CRTSH_TTL:
            return hit[1]
        pending = _crtsh_inflight.get(domain)
        if pending is None:
            pending = _crtsh_inflight[domain] = Future()
            owner = True
        else:
            owner = False

    if not owner:
        return pending.result()

    try:
        identities = _download_crtsh(domain)
    except BaseException as exc:
        pending.set_exception(exc)
        raise
    else:
        pending.set_result(identities)
        with _crtsh_lock:
            _crtsh_cache[domain] = (time.monotonic(), identities)
        return identities
    finally:
        with _crtsh_lock:
            _crtsh_inflight.pop(domain, None)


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
    # Works anonymously; an optional key only raises the rate limits.
    key = keys.get_key("urlscan")
    data = fetch_json(
        f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100",
        retries=2,
        headers={"API-Key": key} if key else None,
    )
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


# --- Sources that need an API key (skipped when none is configured) -----------------


def _key(service: str) -> str:
    key = keys.get_key(service)
    if not key:  # only reachable if the key vanished between selection and use
        raise SourceError(f"no API key (rangus keys set {service})")
    return key


def _labels_to_hosts(labels: Iterable[object], domain: str) -> Iterable[str]:
    """APIs that return bare labels ("www") as well as full names; make them full names."""
    for label in labels:
        if isinstance(label, str) and label.strip():
            name = label.strip().rstrip(".").lower()
            yield name if in_domain(name, domain) else f"{name}.{domain}"


# VirusTotal's free tier allows 4 requests a minute; each page is one.
_VIRUSTOTAL_MAX_PAGES = 3


def _from_virustotal(domain: str) -> set[str]:
    """VirusTotal v3 domain relationship `subdomains` (cursor-paged via links.next)."""
    headers = {"x-apikey": _key("virustotal")}
    url: str | None = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40"
    names: set[str] = set()
    for _ in range(_VIRUSTOTAL_MAX_PAGES):
        if not url:
            break
        data = fetch_json(url, retries=1, headers=headers)
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise SourceError("returned no usable data")
        names |= _collect(
            (o["id"] for o in data["data"] if isinstance(o, dict) and isinstance(o.get("id"), str)),
            domain,
        )
        links = data.get("links")
        next_url = links.get("next") if isinstance(links, dict) else None
        url = next_url if isinstance(next_url, str) else None
    return names


def _from_securitytrails(domain: str) -> set[str]:
    """SecurityTrails subdomain list (returned as labels without the domain)."""
    data = fetch_json(
        f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
        "?children_only=false&include_inactive=true",
        retries=2,
        headers={"APIKEY": _key("securitytrails")},
    )
    if not isinstance(data, dict) or not isinstance(data.get("subdomains"), list):
        raise SourceError("returned no usable data")
    return _collect(_labels_to_hosts(data["subdomains"], domain), domain)


def _from_chaos(domain: str) -> set[str]:
    """ProjectDiscovery Chaos dataset (returned as labels without the domain)."""
    data = fetch_json(
        f"https://dns.projectdiscovery.io/dns/{domain}/subdomains",
        retries=2,
        headers={"Authorization": _key("chaos")},
    )
    if not isinstance(data, dict) or not isinstance(data.get("subdomains"), list):
        raise SourceError("returned no usable data")
    return _collect(_labels_to_hosts(data["subdomains"], domain), domain)


def _from_otx(domain: str) -> set[str]:
    """AlienVault OTX passive DNS for the domain."""
    data = fetch_json(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        retries=2,
        headers={"X-OTX-API-KEY": _key("otx")},
    )
    if not isinstance(data, dict) or not isinstance(data.get("passive_dns"), list):
        raise SourceError("returned no usable data")
    return _collect(
        (
            r["hostname"]
            for r in data["passive_dns"]
            if isinstance(r, dict) and isinstance(r.get("hostname"), str)
        ),
        domain,
    )


@dataclass(frozen=True)
class _Source:
    name: str  # stored in results as SubdomainResult.source
    label: str  # shown in progress output
    fn: Callable[[str], set[str]]
    key: str | None = None  # keys.SERVICES name this source requires, if any


# Fixed order: when two sources find the same name, the earlier one is credited.
_SOURCES: tuple[_Source, ...] = (
    _Source("crt.sh", "crt.sh", _from_crtsh),
    _Source("certspotter", "CertSpotter", _from_certspotter),
    _Source("hackertarget", "HackerTarget", _from_hackertarget),
    _Source("subdomain.center", "subdomain.center", _from_subdomain_center),
    _Source("urlscan", "urlscan.io", _from_urlscan),
    _Source("virustotal", "VirusTotal", _from_virustotal, key="virustotal"),
    _Source("securitytrails", "SecurityTrails", _from_securitytrails, key="securitytrails"),
    _Source("chaos", "Chaos", _from_chaos, key="chaos"),
    _Source("otx", "AlienVault OTX", _from_otx, key="otx"),
)


def active_sources() -> tuple[list[_Source], list[_Source]]:
    """(sources that will run, keyed sources skipped because no key is configured)."""
    active: list[_Source] = []
    skipped: list[_Source] = []
    for s in _SOURCES:
        (active if s.key is None or keys.get_key(s.key) else skipped).append(s)
    return active, skipped


def source_labels() -> list[str]:
    """Labels of the sources a run would use right now."""
    return [s.label for s in active_sources()[0]]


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
    sources, skipped = active_sources()

    if verbose:
        console.print(f"[bold]Subdomain sources for {domain}[/bold]")
        for s in sources:
            console.print(f"  [dim]• Querying {s.label} ...[/dim]")
        if skipped:
            console.print(
                f"  [dim]• No API key for: {', '.join(s.label for s in skipped)} "
                "(optional – see: rangus keys list)[/dim]"
            )

    # Sources are independent hosts, so query them concurrently.
    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        futures = [(s.name, pool.submit(_query, s.label, s.fn, domain, verbose)) for s in sources]
        source_results = [(name, future.result()) for name, future in futures]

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
