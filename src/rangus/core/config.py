"""Configuration and defaults for rangus."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Settings:
    # HTTP
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
    timeout: float = 30.0
    max_retries: int = 3

    # Rate limiting (be polite)
    min_delay: float = 2.0          # seconds between search requests
    max_delay: float = 5.0

    # Proxies (optional)
    proxy: Optional[str] = None

    # Email discovery
    max_dork_results: int = 50
    dork_templates: list[str] = field(default_factory=lambda: [
        'site:{domain} "@{domain}"',
        'site:{domain} ("email" OR "e-mail" OR "contact") "@{domain}"',
        '"{domain}" "@{domain}" (contact OR email OR "e-mail")',
        'site:{domain} filetype:pdf "@{domain}"',
        'site:{domain} (filetype:xls OR filetype:xlsx OR filetype:csv) "@{domain}"',
        'intext:"@{domain}" (contact OR email OR employee OR staff)',
    ])


settings = Settings()
