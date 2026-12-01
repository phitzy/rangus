"""Dork templates and query builders for email discovery."""

from rangus.core.config import settings


# Default passive dorks for finding emails related to a domain.
#
# These target DuckDuckGo, which supports `site:`, `filetype:` and quoted
# phrases, but NOT Google-only operators such as `intext:`, and handles
# OR/parentheses loosely. Keeping each query simple gives better results
# than one complex query. Note that search engines ignore the "@" itself;
# it is kept in quoted phrases only because it does no harm on engines
# that do respect it.
DEFAULT_EMAIL_DORKS = [
    'site:{domain} "@{domain}"',
    "site:{domain} email",
    "site:{domain} contact",
    '"@{domain}" email',
    '"@{domain}" contact',
    'site:{domain} filetype:pdf "@{domain}"',
    'site:linkedin.com "@{domain}"',
]


def build_email_dorks(domain: str, extra: list[str] | None = None) -> list[str]:
    """
    Return ready-to-use search queries for the given domain.

    Uses `settings.dork_templates` if any are configured, otherwise
    DEFAULT_EMAIL_DORKS. `extra` templates are appended.
    """
    templates = list(settings.dork_templates or DEFAULT_EMAIL_DORKS)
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