"""Configuration and defaults for rangus."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Settings:
    # HTTP
    user_agent: str = (
        "Mozilla/5.0 (compatible; rangus/0.1; +https://github.com/yourname/rangus)"
    )
    timeout: float = 30.0
    max_retries: int = 3

    # Rate limiting (be polite)
    min_delay: float = 1.5          # seconds between requests
    max_delay: float = 4.0

    # Proxies (optional)
    proxy: Optional[str] = None

    # Google dorking
    max_dork_results: int = 50
    dork_templates: list[str] = field(default_factory=lambda: [
        'site:{domain} "@{domain}"',
        'site:{domain} "email" OR "e-mail" OR contact',
        '"{domain}" "@{domain}" -www',
        'site:{domain} filetype:pdf "@{domain}"',
    ])


settings = Settings()
