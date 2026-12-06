"""
Optional API keys for paid / registered sources.

A key is looked up, in order, from:
  1. the environment variable RANGUS_<SERVICE>_KEY (e.g. RANGUS_VIRUSTOTAL_KEY)
  2. the `[keys]` table of a monitor config (while that config is running)
  3. the OS credential store via `keyring` (Windows Credential Manager,
     macOS Keychain, Secret Service on Linux), set with `rangus keys set`

Keys are never accepted as command-line arguments (they'd end up in shell
history and process listings) and are never printed except masked.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

KEYRING_SERVICE = "rangus"


@dataclass(frozen=True)
class Service:
    name: str
    label: str
    used_for: str
    signup_url: str

    @property
    def env_var(self) -> str:
        return f"RANGUS_{self.name.upper()}_KEY"


SERVICES: dict[str, Service] = {
    s.name: s
    for s in (
        Service("virustotal", "VirusTotal", "subdomains", "https://www.virustotal.com/gui/my-apikey"),
        Service("securitytrails", "SecurityTrails", "subdomains", "https://securitytrails.com/app/account/credentials"),
        Service("chaos", "ProjectDiscovery Chaos", "subdomains", "https://cloud.projectdiscovery.io/"),
        Service("otx", "AlienVault OTX", "subdomains", "https://otx.alienvault.com/api"),
        Service("urlscan", "urlscan.io", "subdomains (higher rate limits)", "https://urlscan.io/user/profile/"),
        Service("hunter", "Hunter.io", "emails", "https://hunter.io/api-keys"),
    )
}


class KeyStoreError(RuntimeError):
    """The OS credential store is unavailable or refused the operation."""


# Keys from a monitor config's [keys] table, active only while it runs.
_config_keys: dict[str, str] = {}

# Keyring answers (hits and misses) for this process. Each OS credential store
# read can take tens of milliseconds and a run asks for the same keys several
# times, so read each service once; set_key/delete_key refresh the entry.
_keyring_cache: dict[str, str | None] = {}


def clear_cache() -> None:
    """Forget cached keyring answers (e.g. after the store changed outside rangus)."""
    _keyring_cache.clear()


def _service(name: str) -> Service:
    try:
        return SERVICES[name]
    except KeyError:
        raise ValueError(
            f"unknown service {name!r} (choose from {', '.join(SERVICES)})"
        ) from None


def _keyring() -> Any:
    """The keyring module, imported lazily (it's slow to import)."""
    try:
        import keyring
    except ImportError as exc:  # pragma: no cover - keyring is a dependency
        raise KeyStoreError("the 'keyring' package is not installed") from exc
    return keyring


def _from_keyring(name: str) -> str | None:
    if name in _keyring_cache:
        return _keyring_cache[name]
    try:
        value = _keyring().get_password(KEYRING_SERVICE, name) or None
    except Exception:  # no backend (e.g. headless Linux), locked store, ...
        value = None
    _keyring_cache[name] = value
    return value


def lookup(name: str) -> tuple[str | None, str]:
    """(key, where it came from) – where is "env", "config", "keyring" or ""."""
    service = _service(name)
    if env_value := os.environ.get(service.env_var, "").strip():
        return env_value, "env"
    if config_value := _config_keys.get(name, ""):
        return config_value, "config"
    if stored := _from_keyring(name):
        return stored, "keyring"
    return None, ""


def get_key(name: str) -> str | None:
    """The API key for `name`, or None if it isn't configured anywhere."""
    return lookup(name)[0]


def set_key(name: str, value: str) -> None:
    """Store a key in the OS credential store."""
    _service(name)
    value = value.strip()
    if not value:
        raise ValueError("empty key")
    _keyring_cache.pop(name, None)
    try:
        _keyring().set_password(KEYRING_SERVICE, name, value)
    except KeyStoreError:
        raise
    except Exception as exc:
        raise KeyStoreError(f"could not save to the OS credential store: {exc}") from exc
    _keyring_cache[name] = value


def delete_key(name: str) -> bool:
    """Remove a key from the OS credential store. Returns False if none was stored."""
    _service(name)
    if _from_keyring(name) is None:
        return False
    _keyring_cache.pop(name, None)
    try:
        _keyring().delete_password(KEYRING_SERVICE, name)
    except Exception as exc:
        raise KeyStoreError(f"could not delete from the OS credential store: {exc}") from exc
    _keyring_cache[name] = None
    return True


def mask(value: str) -> str:
    """Show only enough of a key to tell keys apart."""
    return "••••" + value[-4:] if len(value) > 8 else "••••"


def resolve_config_keys(table: Mapping[str, Any]) -> dict[str, str]:
    """
    Validate a config [keys] table. A value is either "env:VARIABLE" (read
    from that environment variable when the config is loaded) or the key
    itself (plain text in the file – prefer `rangus keys set`).
    Raises ValueError for unknown services or bad values.
    """
    resolved: dict[str, str] = {}
    for name, raw in table.items():
        _service(name)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"key for {name} must be a non-empty string")
        raw = raw.strip()
        if raw.startswith("env:"):
            var = raw[4:].strip()
            value = os.environ.get(var, "").strip()
            if not value:
                raise ValueError(f"key for {name}: environment variable {var} is not set")
            resolved[name] = value
        else:
            resolved[name] = raw
    return resolved


@contextmanager
def config_keys(keys: Mapping[str, str]) -> Iterator[None]:
    """Make a config's keys available to sources for the duration of a run."""
    saved = dict(_config_keys)
    _config_keys.update(keys)
    try:
        yield
    finally:
        _config_keys.clear()
        _config_keys.update(saved)
