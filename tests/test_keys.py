"""Tests for optional API keys: storage, lookup order, CLI, and the keyed sources."""

import json

import httpx
import pytest
from typer.testing import CliRunner

from rangus import monitor as monitor_mod
from rangus.cli import app
from rangus.core import keys
from rangus.modules import emails, subdomains
from rangus.utils import http
from rangus.utils.http import HTTPError

runner = CliRunner()
SECRET = "sk-live-0123456789abcdef"


# --- Lookup order and storage ----------------------------------------------------------


def test_lookup_order_env_then_config_then_keyring(fake_keyring, monkeypatch):
    assert keys.lookup("virustotal") == (None, "")
    keys.set_key("virustotal", "from-keyring")
    assert keys.lookup("virustotal") == ("from-keyring", "keyring")
    with keys.config_keys({"virustotal": "from-config"}):
        assert keys.lookup("virustotal") == ("from-config", "config")
        monkeypatch.setenv("RANGUS_VIRUSTOTAL_KEY", "from-env")
        assert keys.lookup("virustotal") == ("from-env", "env")
    monkeypatch.delenv("RANGUS_VIRUSTOTAL_KEY")
    assert keys.lookup("virustotal") == ("from-keyring", "keyring")  # config scope ended


def _count_reads(fake_keyring, monkeypatch):
    reads = []
    real = fake_keyring.get_password
    monkeypatch.setattr(fake_keyring, "get_password", lambda svc, n: reads.append(n) or real(svc, n))
    return reads


def test_keyring_read_once_per_process(fake_keyring, monkeypatch):
    keys.set_key("virustotal", "vt")
    reads = _count_reads(fake_keyring, monkeypatch)
    for _ in range(3):
        assert keys.get_key("virustotal") == "vt"
        assert keys.get_key("otx") is None  # misses are cached too
    subdomains.source_labels()
    subdomains.active_sources()
    assert sorted(reads) == ["chaos", "otx", "securitytrails"]  # virustotal cached by set_key


def test_set_and_delete_refresh_cached_keys(fake_keyring):
    assert keys.get_key("hunter") is None
    keys.set_key("hunter", "first")
    assert keys.get_key("hunter") == "first"
    keys.set_key("hunter", "second")
    assert keys.get_key("hunter") == "second"
    assert keys.delete_key("hunter") is True
    assert keys.get_key("hunter") is None


def test_cli_emails_checks_missing_keys_once(monkeypatch):
    calls = []
    real = emails.missing_keys
    monkeypatch.setattr(emails, "missing_keys", lambda s: calls.append(1) or real(s))
    monkeypatch.setattr(emails, "run", lambda *a, **k: [])
    result = runner.invoke(app, ["emails", "example.com", "--sources", "certs"])
    assert result.exit_code == 0, result.output
    assert len(calls) == 1


def test_set_delete_and_validation(fake_keyring):
    keys.set_key("hunter", "  abc123  ")
    assert fake_keyring.store[("rangus", "hunter")] == "abc123"
    assert keys.delete_key("hunter") is True
    assert keys.delete_key("hunter") is False
    with pytest.raises(ValueError):
        keys.set_key("nope", "x")
    with pytest.raises(ValueError):
        keys.set_key("hunter", "   ")


def test_unavailable_keyring_reads_as_missing_and_set_explains(monkeypatch):
    class Broken:
        def get_password(self, *a):
            raise RuntimeError("no backend")

        set_password = get_password

    monkeypatch.setattr(keys, "_keyring", lambda: Broken())
    assert keys.get_key("otx") is None
    with pytest.raises(keys.KeyStoreError):
        keys.set_key("otx", "abc")


def test_mask_never_reveals_short_keys():
    assert keys.mask(SECRET) == "••••cdef"
    assert keys.mask("short") == "••••"


def test_resolve_config_keys(monkeypatch):
    monkeypatch.setenv("MY_VT", "vt-from-env")
    assert keys.resolve_config_keys({"virustotal": "env:MY_VT", "hunter": "literal"}) == {
        "virustotal": "vt-from-env",
        "hunter": "literal",
    }
    for bad in ({"shodan": "x"}, {"otx": ""}, {"otx": 5}, {"otx": "env:UNSET_VAR_123"}):
        with pytest.raises(ValueError):
            keys.resolve_config_keys(bad)


def test_errors_never_leak_query_string_keys():
    err = HTTPError("Client error for url https://api.x.io/v2/s?domain=a.com&api_key=SECRET1")
    assert "SECRET1" not in str(err)
    assert "api_key=***" in str(err)


# --- CLI -----------------------------------------------------------------------------


def test_cli_set_prompts_hidden_and_never_echoes(fake_keyring):
    result = runner.invoke(app, ["keys", "set", "virustotal"], input=SECRET + "\n")
    assert result.exit_code == 0, result.output
    assert fake_keyring.store[("rangus", "virustotal")] == SECRET
    assert SECRET not in result.output
    assert "••••cdef" in result.stderr


def test_cli_set_from_stdin(fake_keyring):
    result = runner.invoke(app, ["keys", "set", "Hunter", "--stdin"], input=SECRET + "\n")
    assert result.exit_code == 0, result.output
    assert fake_keyring.store[("rangus", "hunter")] == SECRET


def test_cli_set_rejects_unknown_service_and_empty_key(fake_keyring):
    assert runner.invoke(app, ["keys", "set", "shodan"], input="x\n").exit_code == 1
    assert runner.invoke(app, ["keys", "set", "otx", "--stdin"], input="\n").exit_code == 1
    assert fake_keyring.store == {}


def test_cli_list_masks_and_shows_origin(fake_keyring, monkeypatch, tmp_path):
    keys.set_key("virustotal", SECRET)
    monkeypatch.setenv("RANGUS_OTX_KEY", "otx-env-key-9876")
    config = tmp_path / "rangus.toml"
    config.write_text(
        '[keys]\nhunter = "hunter-config-key-5555"\n[[target]]\ndomain = "example.com"\n',
        encoding="utf-8",
    )
    from rangus.utils.output import console as out_console

    monkeypatch.setattr(out_console, "width", 250)  # keep table cells on one line
    result = runner.invoke(app, ["keys", "list", "--config", str(config)])
    assert result.exit_code == 0, result.output
    out = result.stdout
    assert SECRET not in out and "otx-env-key-9876" not in out
    assert "••••cdef" in out and "OS credential store" in out
    assert "••••9876" in out and "environment variable" in out
    assert "••••5555" in out and "monitor config" in out
    assert "not set" in out  # e.g. chaos


def test_cli_delete(fake_keyring):
    keys.set_key("chaos", "abc")
    assert runner.invoke(app, ["keys", "delete", "chaos"]).exit_code == 0
    assert fake_keyring.store == {}
    again = runner.invoke(app, ["keys", "delete", "chaos"])
    assert again.exit_code == 0 and "No ProjectDiscovery Chaos key" in again.stderr


# --- Keyed subdomain sources ---------------------------------------------------------------


@pytest.fixture
def api(monkeypatch):
    """Route subdomain-source HTTP calls by host; record headers sent."""
    state = {"responses": {}, "seen": []}

    def fake_json(url, retries=None, timeout=None, headers=None):
        host = httpx.URL(url).host
        state["seen"].append((host, url, headers or {}))
        value = state["responses"].get(host, RuntimeError(f"{host} down"))
        if callable(value):
            value = value(url)
        if isinstance(value, Exception):
            raise value
        return value

    def fake_text(url, retries=None, timeout=None, headers=None):
        raise RuntimeError("down")

    monkeypatch.setattr(subdomains, "fetch_json", fake_json)
    monkeypatch.setattr(subdomains, "fetch_text", fake_text)
    return state


def test_keyed_sources_skipped_without_keys(api):
    active, skipped = subdomains.active_sources()
    assert {s.name for s in skipped} == {"virustotal", "securitytrails", "chaos", "otx"}
    assert "urlscan" in {s.name for s in active}  # works anonymously
    assert not any("virustotal" in h for h, _, _ in api["seen"])


def test_virustotal_pages_with_key_header(api):
    keys.set_key("virustotal", "vt-key")
    pages = {
        "https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40": {
            "data": [{"id": "a.example.com"}, {"id": "evil.com"}, "junk"],
            "links": {"next": "https://www.virustotal.com/api/v3/next-page"},
        },
        "https://www.virustotal.com/api/v3/next-page": {"data": [{"id": "b.example.com"}]},
    }
    api["responses"]["www.virustotal.com"] = lambda url: pages[url]
    assert subdomains._from_virustotal("example.com") == {"a.example.com", "b.example.com"}
    assert all(h == {"x-apikey": "vt-key"} for _, _, h in api["seen"])


@pytest.mark.parametrize(
    "service, host, fn, header",
    [
        ("securitytrails", "api.securitytrails.com", subdomains._from_securitytrails, "APIKEY"),
        ("chaos", "dns.projectdiscovery.io", subdomains._from_chaos, "Authorization"),
    ],
)
def test_label_based_sources(api, service, host, fn, header):
    keys.set_key(service, "k-123")
    api["responses"][host] = {"subdomains": ["www", "api.dev", "mail.example.com", "", 7]}
    assert fn("example.com") == {"www.example.com", "api.dev.example.com", "mail.example.com"}
    assert api["seen"][0][2] == {header: "k-123"}


def test_otx_passive_dns(api):
    keys.set_key("otx", "otx-key")
    api["responses"]["otx.alienvault.com"] = {
        "passive_dns": [{"hostname": "vpn.example.com"}, {"hostname": "other.net"}, {}]
    }
    assert subdomains._from_otx("example.com") == {"vpn.example.com"}
    assert api["seen"][0][2] == {"X-OTX-API-KEY": "otx-key"}


def test_urlscan_sends_key_only_when_set(api):
    api["responses"]["urlscan.io"] = {"results": []}
    subdomains._from_urlscan("example.com")
    keys.set_key("urlscan", "us-key")
    subdomains._from_urlscan("example.com")
    assert [h for _, _, h in api["seen"]] == [{}, {"API-Key": "us-key"}]


def test_run_includes_keyed_source_with_credit_after_free_ones(api):
    keys.set_key("chaos", "k")
    api["responses"]["api.subdomain.center"] = ["a.example.com"]
    api["responses"]["dns.projectdiscovery.io"] = {"subdomains": ["a", "b"]}
    results = subdomains.run("example.com", verbose=True)
    assert [(r.subdomain, r.source) for r in results] == [
        ("a.example.com", "subdomain.center"),
        ("b.example.com", "chaos"),
    ]


# --- Hunter.io -----------------------------------------------------------------------------

HUNTER_RESPONSE = {
    "data": {
        "domain": "example.com",
        "emails": [
            {"value": "jane@example.com", "sources": [{"uri": "https://example.com/team"}]},
            {"value": "bob@example.com", "sources": []},
            {"value": "x@other.org"},
            "junk",
        ],
    }
}


@pytest.fixture
def hunter(monkeypatch):
    calls = []

    def fake_json(url, retries=None, timeout=None, headers=None):
        calls.append((url, headers))
        value = calls_answers.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    calls_answers = []
    monkeypatch.setattr(emails, "fetch_json", fake_json)
    monkeypatch.setattr(subdomains, "crtsh_identities", lambda d: [])
    monkeypatch.setattr(emails, "fetch", lambda *a, **k: (_ for _ in ()).throw(HTTPError("404", 404)))
    monkeypatch.setattr(emails, "_search_duckduckgo", lambda q: '<div class="no-results"></div>')
    monkeypatch.setattr(emails, "polite_delay", lambda: None)
    return calls, calls_answers


def test_hunter_extracts_with_source_urls_and_header_auth(hunter):
    calls, answers = hunter
    keys.set_key("hunter", "h-key")
    answers.append(HUNTER_RESPONSE)
    results = emails.run("example.com", sources=["hunter"], verbose=False)
    assert [(r.email, r.source, r.url) for r in results] == [
        ("jane@example.com", "hunter", "https://example.com/team"),
        ("bob@example.com", "hunter", "https://hunter.io/search/example.com"),
    ]
    url, headers = calls[0]
    assert headers == {"X-API-KEY": "h-key"} and "h-key" not in url
    assert "limit=100" in url


def test_hunter_free_plan_falls_back_to_10(hunter):
    calls, answers = hunter
    keys.set_key("hunter", "h-key")
    answers.extend([HTTPError("pagination_error", 400), HUNTER_RESPONSE])
    assert len(emails.run("example.com", sources=["hunter"], verbose=False)) == 2
    assert "limit=10" in calls[1][0] and "limit=100" not in calls[1][0]


def test_hunter_skipped_by_default_without_key(hunter):
    calls, _ = hunter
    assert emails.run("example.com", verbose=False) == []
    assert calls == []


def test_hunter_explicit_without_key_errors(hunter):
    with pytest.raises(ValueError, match="needs an API key"):
        emails.run("example.com", sources=["hunter"], verbose=False)
    result = runner.invoke(app, ["emails", "example.com", "--sources", "hunter"])
    assert result.exit_code == 1
    assert "rangus keys set hunter" in result.stderr


# --- Monitor config [keys] -------------------------------------------------------------


def test_monitor_config_keys_scope_the_run(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_CHAOS", "chaos-from-env")
    config = tmp_path / "rangus.toml"
    config.write_text(
        '[defaults]\nstate_dir = "state"\n[keys]\nchaos = "env:MY_CHAOS"\n'
        '[[target]]\ndomain = "example.com"\n',
        encoding="utf-8",
    )
    cfg = monitor_mod.load_config(config)
    assert cfg.keys == {"chaos": "chaos-from-env"}

    seen = []
    monkeypatch.setattr(
        subdomains, "run", lambda d, verbose=True: seen.append(keys.get_key("chaos")) or []
    )
    monitor_mod.run_once(cfg, verbose=False)
    assert seen == ["chaos-from-env"]
    assert keys.get_key("chaos") is None  # not leaked after the run


def test_monitor_every_picks_up_keys_stored_between_runs(fake_keyring, tmp_path, monkeypatch):
    config = tmp_path / "rangus.toml"
    config.write_text('[[target]]\ndomain = "example.com"\n', encoding="utf-8")
    seen = []
    monkeypatch.setattr(monitor_mod, "run_once", lambda cfg, verbose=True: seen.append(keys.get_key("chaos")) or [])
    sleeps = []

    def sleep(_):
        sleeps.append(1)
        if len(sleeps) > 1:
            raise KeyboardInterrupt
        fake_keyring.store[("rangus", "chaos")] = "added-elsewhere"  # e.g. another terminal

    monkeypatch.setattr("rangus.cli.time.sleep", sleep)
    result = runner.invoke(app, ["monitor", str(config), "--every", "1h", "--quiet"])
    assert result.exit_code == 0, result.output
    assert seen == [None, "added-elsewhere"]


def test_monitor_config_rejects_bad_keys_table(tmp_path):
    config = tmp_path / "rangus.toml"
    config.write_text('[keys]\nshodan = "x"\n[[target]]\ndomain = "example.com"\n', encoding="utf-8")
    with pytest.raises(monitor_mod.ConfigError, match=r"\[keys\]"):
        monitor_mod.load_config(config)


def test_http_headers_reach_the_request(monkeypatch):
    seen = {}

    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler), headers={"User-Agent": "ua"})
    monkeypatch.setattr(http, "_shared_client", lambda: client)
    assert http.fetch_json("https://x.test/", retries=1, headers={"x-apikey": "k"}) == {"ok": True}
    assert seen["x-apikey"] == "k" and seen["user-agent"] == "ua"
    assert json.dumps({"ok": True})  # sanity: json import used
