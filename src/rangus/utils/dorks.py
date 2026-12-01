"""Dork templates and query builders for email discovery."""

from rangus.core.config import settings


# High-signal passive dorks for finding emails related to a domain.
# These are intentionally conservative to reduce noise.
DEFAULT_EMAIL_DORKS = [
    'site:{domain} "@{domain}"',
    'site:{domain} ("email" OR "e-mail" OR "contact") "@{domain}"',
    '"{domain}" "@{domain}" (contact OR email OR "e-mail")',
    'site:{domain} filetype:pdf "@{domain}"',
    'site:{domain} filetype:xls OR filetype:xlsx OR filetype:csv "@{domain}"',
    'intext:"@{domain}" (password OR username OR login OR employee)',
    'site:linkedin.com/in "@{domain}"',
]


def build_email_dorks(domain: str, extra: list[str] | None = None) -> list[str]:
    """
    Return ready-to-use search queries for the given domain.
    """
    templates = list(settings.dork_templates) if settings.dork_templates else DEFAULT_EMAIL_DORKS
    if extra:
        templates.extend(extra)

    dorks = []
    seen = set()
    for t in templates:
        q = t.format(domain=domain).strip()
        if q and q not in seen:
            seen.add(q)
            dorks.append(q)
    return dorks
