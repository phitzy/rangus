"""
Passive subdomain discovery.

Primary source: Certificate Transparency logs via crt.sh
(additional public sources can be added later).
"""

from __future__ import annotations

from rangus.core.models import SubdomainResult


def run(domain: str) -> list[SubdomainResult]:
    """
    Discover subdomains of `domain` using only passive sources.
    """
    results: list[SubdomainResult] = []

    # TODO:
    # 1. Query crt.sh for certificates issued for %.domain
    # 2. Extract unique hostnames
    # 3. Optionally enrich with other passive sources
    # 4. Return structured results

    return results
