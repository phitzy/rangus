"""Shared test setup."""

import pytest

from rangus.modules import subdomains
from rangus.utils import http


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any real HTTP request; tests must stub what they need."""

    def blocked():
        raise RuntimeError("network access is disabled in tests")

    monkeypatch.setattr(http, "_shared_client", blocked)


@pytest.fixture(autouse=True)
def fresh_crtsh_cache():
    """The crt.sh cache is process-wide; don't let it leak between tests."""
    subdomains._crtsh_cache.clear()
    yield
    subdomains._crtsh_cache.clear()
