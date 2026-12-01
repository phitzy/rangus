"""Simple polite rate limiting."""

from __future__ import annotations

import random
import time

from rangus.core.config import settings


def polite_delay() -> None:
    """Sleep for a random interval between min_delay and max_delay."""
    delay = random.uniform(settings.min_delay, settings.max_delay)
    time.sleep(delay)
