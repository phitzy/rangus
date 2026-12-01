"""Google dork templates and query builders for email discovery."""

from rangus.core.config import settings


def build_email_dorks(domain: str) -> list[str]:
    """
    Return a list of ready-to-use Google dork queries for the given domain.
    """
    return [template.format(domain=domain) for template in settings.dork_templates]


# Additional specialized dorks can be added here later:
# - filetype-specific
# - LinkedIn / document leaks
# - "contact us" page patterns
# etc.
