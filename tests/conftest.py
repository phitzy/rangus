"""Shared test setup."""

import pytest

from rangus.core import keys
from rangus.modules import subdomains
from rangus.utils import http


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any real HTTP request; tests must stub what they need."""

    def blocked():
        raise RuntimeError("network access is disabled in tests")

    monkeypatch.setattr(http, "_shared_client", blocked)


class FakeKeyring:
    """In-memory stand-in for the OS credential store."""

    def __init__(self):
        self.store = {}

    def get_password(self, service, name):
        return self.store.get((service, name))

    def set_password(self, service, name, value):
        self.store[(service, name)] = value

    def delete_password(self, service, name):
        del self.store[(service, name)]


@pytest.fixture(autouse=True)
def fake_keyring(monkeypatch):
    """Never touch the real credential store or the developer's RANGUS_*_KEY variables."""
    ring = FakeKeyring()
    monkeypatch.setattr(keys, "_keyring", lambda: ring)
    for service in keys.SERVICES.values():
        monkeypatch.delenv(service.env_var, raising=False)
    keys._config_keys.clear()
    keys.clear_cache()
    return ring


@pytest.fixture(autouse=True)
def fresh_crtsh_cache():
    """The crt.sh cache is process-wide; don't let it leak between tests."""
    subdomains._crtsh_cache.clear()
    yield
    subdomains._crtsh_cache.clear()
