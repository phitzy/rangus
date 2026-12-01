"""Email extraction and validation helpers."""

from __future__ import annotations

import re

# Practical email regex for OSINT – prioritizes reducing false positives
# while still catching common real addresses.
EMAIL_RE = re.compile(
    r"""
    (?<![\w.-])                             # not preceded by word/dot/hyphen
    (
        [a-zA-Z0-9._%+\-]+                  # local part
        @
        [a-zA-Z0-9.\-]+                     # domain labels
        \.
        [a-zA-Z]{2,}                        # TLD
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)


def extract_emails(text: str) -> list[str]:
    """Return unique email addresses found in text (lowercase)."""
    if not text:
        return []
    found = EMAIL_RE.findall(text)
    seen: set[str] = set()
    result: list[str] = []
    for e in found:
        e = e.lower().rstrip(".,;:()[]<>\"'")
        # Basic sanity
        if e.count("@") != 1:
            continue
        local, domain = e.split("@", 1)
        if not local or not domain or "." not in domain:
            continue
        if e not in seen:
            seen.add(e)
            result.append(e)
    return result


def belongs_to_domain(email: str, domain: str) -> bool:
    """
    Return True if the email's domain matches the target
    (exact or subdomain of the target).
    """
    email = email.lower()
    domain = domain.lower()
    if "@" not in email:
        return False
    host = email.split("@", 1)[1]
    return host == domain or host.endswith("." + domain)
