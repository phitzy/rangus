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
    # Custom dork templates ({domain} is substituted). Leave empty to use
    # rangus.utils.dorks.DEFAULT_EMAIL_DORKS.
    dork_templates: list[str] = field(default_factory=list)


settings = Settings()