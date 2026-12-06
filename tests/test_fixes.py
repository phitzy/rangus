"""Regression tests for the optimization / robustness pass."""

import json

import httpx
import pytest
from typer.testing import CliRunner

from rangus.cli import app
from rangus.core.models import EmailResult, ReconReport, SubdomainResult
from rangus.modules import emails as emails_mod
from rangus.modules import subdomains as subdomains_mod
from rangus.utils import http
from rangus.utils.diff import BaselineError, diff_reports, load_baseline
from rangus.utils.domain import in_domain, normalize_domain

runner = CliRunner()


# --- Domain helpers ------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    ["example.com", " Example.COM ", "example.com.", "https://example.com/about", "example.com:443"],
)
def test_normalize_domain_accepts_messy_input(raw):
    assert normalize_domain(raw) == "example.com"


@pytest.mark.parametrize("raw", ["", "localhost", "exa mple.com", "a@b.com", "..."])
def test_normalize_domain_rejects_garbage(raw):
    with pytest.raises(ValueError):
        normalize_domain(raw)


def test_in_domain():
    assert in_domain("a.example.com", "example.com")
    assert in_domain("example.com", "example.com")
    assert not in_domain("badexample.com", "example.com")


# --- Subdomain sources ---------------------------------------------------------------


@pytest.fixture
def sources(monkeypatch):
    """
    Stub the HTTP layer per subdomain source. A value may be data, an
    exception to raise, or a callable taking the URL. Sources a test doesn't
    set are "down", so tests only need to set the sources they care about.
    """
    down = RuntimeError("not stubbed")
    state = {"crt": [], "ht": "", "certspotter": down, "center": down, "urlscan": down}
    hosts = {
        "crt.sh": "crt",
        "api.certspotter.com": "certspotter",
        "api.subdomain.center": "center",
        "urlscan.io": "urlscan",
        "api.hackertarget.com": "ht",
    }

    def answer(url, retries=None, timeout=None, headers=None):
        value = state[hosts[httpx.URL(url).host]]
        if isinstance(value, Exception):
            raise value
        return value(url) if callable(value) else value

    fake_json = fake_text = answer

    monkeypatch.setattr(subdomains_mod, "fetch_json", fake_json)
    monkeypatch.setattr(subdomains_mod, "fetch_text", fake_text)
    return state


def test_hackertarget_host_containing_error_is_kept(sources):
    sources["ht"] = "errors.example.com,1.2.3.4\nwww.example.com,1.2.3.5\n"
    names = [r.subdomain for r in subdomains_mod.run("example.com", verbose=False)]
    assert names == ["errors.example.com", "www.example.com"]


def test_hackertarget_real_error_is_a_failure(sources):
    sources["crt"] = RuntimeError("down")
    sources["ht"] = "API count exceeded - Increase Quota with Membership"
    with pytest.raises(RuntimeError, match="all subdomain sources failed"):
        subdomains_mod.run("example.com", verbose=False)


def test_crtsh_skips_malformed_entries_and_email_sans(sources):
    sources["crt"] = [
        None,
        {"name_value": 123},
        {"name_value": "admin@mail.example.com\n*.api.example.com"},
        {"name_value": "www.example.com, other.org"},
    ]
    names = [r.subdomain for r in subdomains_mod.run("example.com", verbose=True)]
    assert names == ["api.example.com", "www.example.com"]


def test_source_credit_is_deterministic(sources):
    sources["crt"] = [{"name_value": "www.example.com"}]
    sources["ht"] = "www.example.com,1.2.3.4"
    for verbose in (True, False):
        (result,) = subdomains_mod.run("example.com", verbose=verbose)
        assert result.source == "crt.sh"


def test_one_source_down_still_returns_the_other(sources):
    sources["crt"] = RuntimeError("down")
    sources["ht"] = "www.example.com,1.2.3.4"
    assert [r.subdomain for r in subdomains_mod.run("example.com", verbose=False)] == [
        "www.example.com"
    ]


def test_all_five_sources_are_merged_with_fixed_credit(sources):
    sources["crt"] = [{"name_value": "a.example.com"}]
    sources["certspotter"] = [{"id": "1", "dns_names": ["a.example.com", "b.example.com"]}]
    sources["ht"] = "c.example.com,1.2.3.4"
    sources["center"] = ["d.example.com", "evil.com", 5]
    sources["urlscan"] = {
        "results": [
            {"task": {"domain": "e.example.com"}, "page": {"domain": "cdn.other.net"}},
            "junk",
        ]
    }
    results = subdomains_mod.run("example.com", verbose=True)
    assert [(r.subdomain, r.source) for r in results] == [
        ("a.example.com", "crt.sh"),
        ("b.example.com", "certspotter"),
        ("c.example.com", "hackertarget"),
        ("d.example.com", "subdomain.center"),
        ("e.example.com", "urlscan"),
    ]


def test_certspotter_pages_until_short_page_and_caps_requests(sources):
    seen_urls = []

    def pages(url):
        seen_urls.append(url)
        n = len(seen_urls)
        return [{"id": f"{n}{i}", "dns_names": [f"h{n}-{i}.example.com"]} for i in range(100)]

    sources["certspotter"] = pages
    names = subdomains_mod._from_certspotter("example.com")
    assert len(seen_urls) == subdomains_mod._CERTSPOTTER_MAX_PAGES  # full pages: stops at cap
    assert "after=199" in seen_urls[1]
    assert len(names) == 100 * subdomains_mod._CERTSPOTTER_MAX_PAGES

    seen_urls.clear()
    sources["certspotter"] = lambda url: seen_urls.append(url) or [{"id": "9", "dns_names": []}]
    subdomains_mod._from_certspotter("example.com")
    assert len(seen_urls) == 1  # a short page is the last one


@pytest.mark.parametrize("key, bad", [("certspotter", {"x": 1}), ("center", {}), ("urlscan", [])])
def test_new_sources_reject_unexpected_shapes(sources, key, bad):
    sources[key] = bad
    fn = {
        "certspotter": subdomains_mod._from_certspotter,
        "center": subdomains_mod._from_subdomain_center,
        "urlscan": subdomains_mod._from_urlscan,
    }[key]
    with pytest.raises(subdomains_mod.SourceError):
        fn("example.com")


def test_cli_subdomains_all_sources_down_keeps_baseline(sources, tmp_path):
    path = tmp_path / "state.json"
    path.write_text(
        ReconReport(
            target="example.com",
            subdomains=[SubdomainResult(subdomain="a.example.com", source="crt.sh")],
        ).model_dump_json(),
        encoding="utf-8",
    )
    sources["crt"] = RuntimeError("down")
    sources["ht"] = RuntimeError("down")
    result = runner.invoke(
        app, ["subdomains", "example.com", "-q", "--diff", str(path), "-o", str(path)]
    )
    assert result.exit_code == 1
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert [s["subdomain"] for s in saved["subdomains"]] == ["a.example.com"]


# --- Emails ----------------------------------------------------------------------------


def test_emails_no_delay_after_last_request(monkeypatch):
    delays = []
    monkeypatch.setattr(emails_mod, "polite_delay", lambda: delays.append(1))
    monkeypatch.setattr(emails_mod, "_search_duckduckgo", lambda q: "<div class='result__body'></div>")
    emails_mod.run("example.com", max_dorks=3, verbose=False)
    assert len(delays) == 2  # between 3 requests, not after the last


def test_cli_max_dorks_zero_is_rejected():
    result = runner.invoke(app, ["emails", "example.com", "--max-dorks", "0"])
    assert result.exit_code != 0


def test_cli_show_dorks_uses_normalized_domain():
    result = runner.invoke(app, ["emails", "https://Example.com/", "--show-dorks"])
    assert result.exit_code == 0
    assert "site:example.com" in result.stdout


# --- Diff / output / CLI robustness -------------------------------------------------


def test_diff_accepts_one_shot_iterator():
    report = ReconReport(
        target="example.com",
        subdomains=[SubdomainResult(subdomain="a.example.com", source="x")],
        emails=[EmailResult(email="j@example.com", source="x")],
    )
    d = diff_reports(None, report, iter(["subdomains", "emails"]))
    assert d.sections == ("subdomains", "emails")
    assert d.new_count == 2


def test_load_baseline_directory_is_baseline_error(tmp_path):
    with pytest.raises(BaselineError):
        load_baseline(tmp_path, "example.com")


@pytest.fixture
def stub_subs(monkeypatch):
    monkeypatch.setattr(
        subdomains_mod,
        "run",
        lambda domain, verbose=True: [SubdomainResult(subdomain="a.example.com", source="x")],
    )


def test_cli_output_creates_missing_directory(stub_subs, tmp_path):
    out = tmp_path / "new" / "dir" / "out.json"
    result = runner.invoke(app, ["subdomains", "example.com", "-q", "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert json.loads(out.read_text(encoding="utf-8"))["target"] == "example.com"


def test_cli_unwritable_output_still_shows_results(stub_subs, tmp_path):
    result = runner.invoke(
        app, ["subdomains", "example.com", "-q", "-f", "plain", "-o", str(tmp_path)]
    )
    assert result.exit_code == 1
    assert "Could not write" in result.stderr
    assert result.stdout == "a.example.com\n"


def test_cli_error_text_with_markup_does_not_crash(stub_subs, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"target": "x", "emails": "[/bold] oops"}', encoding="utf-8")
    result = runner.invoke(app, ["subdomains", "example.com", "--diff", str(bad)])
    assert result.exit_code == 1
    assert "Bad --diff file" in result.stderr


def test_cli_baseline_target_matches_messy_domain(stub_subs, tmp_path):
    path = tmp_path / "state.json"
    path.write_text(ReconReport(target="example.com").model_dump_json(), encoding="utf-8")
    result = runner.invoke(app, ["subdomains", "Example.com.", "-q", "--diff", str(path)])
    assert result.exit_code == 0, result.output


# --- HTTP retries -------------------------------------------------------------------


@pytest.fixture
def mock_http(monkeypatch):
    calls = []
    responses = []

    def handler(request):
        calls.append(request.url)
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    client = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(http, "_shared_client", lambda: client)
    monkeypatch.setattr(http.time, "sleep", lambda s: None)
    return calls, responses


def test_http_retries_transient_then_succeeds(mock_http):
    calls, responses = mock_http
    responses += [
        httpx.Response(503),
        httpx.ConnectError("boom"),
        httpx.Response(200, json=[1, 2]),
    ]
    assert http.fetch_json("https://x.test/", retries=3) == [1, 2]
    assert len(calls) == 3


def test_http_permanent_4xx_is_not_retried(mock_http):
    calls, responses = mock_http
    responses += [httpx.Response(404)] * 3
    with pytest.raises(RuntimeError):
        http.fetch_text("https://x.test/", retries=3)
    assert len(calls) == 1


def test_http_gives_up_after_retries(mock_http):
    _, responses = mock_http
    responses += [httpx.Response(502)] * 2
    with pytest.raises(RuntimeError, match="Failed after 2 attempts"):
        http.fetch_text("https://x.test/", retries=2)


def test_http_invalid_json_is_runtime_error(mock_http):
    _, responses = mock_http
    responses.append(httpx.Response(200, text="<html>overloaded</html>"))
    with pytest.raises(RuntimeError, match="Invalid JSON"):
        http.fetch_json("https://x.test/", retries=1)


def test_retry_delay_honours_retry_after_and_backs_off_on_429():
    req = httpx.Request("GET", "https://x.test/")
    assert http._retry_delay(1, None) == 1.5  # network error
    assert http._retry_delay(2, httpx.Response(503, request=req)) == 3.0
    assert http._retry_delay(1, httpx.Response(429, request=req)) == 5.0
    asked = httpx.Response(429, headers={"retry-after": "12"}, request=req)
    assert http._retry_delay(1, asked) == 12.0
    huge = httpx.Response(429, headers={"retry-after": "3600"}, request=req)
    assert http._retry_delay(1, huge) == http._MAX_RETRY_AFTER


def test_http_error_carries_status(mock_http):
    _, responses = mock_http
    responses.append(httpx.Response(404))
    with pytest.raises(http.HTTPError) as info:
        http.fetch_text("https://x.test/", retries=1)
    assert info.value.status == 404


def test_http_read_timeout_is_not_retried(mock_http):
    calls, responses = mock_http
    responses += [httpx.ReadTimeout("slow")] * 3
    with pytest.raises(http.HTTPError, match="Timed out"):
        http.fetch_json("https://x.test/", retries=3)
    assert len(calls) == 1


def test_http_connect_timeout_is_still_retried(mock_http):
    calls, responses = mock_http
    responses += [httpx.ConnectTimeout("no route"), httpx.Response(200, json={"ok": 1})]
    assert http.fetch_json("https://x.test/", retries=2) == {"ok": 1}
    assert len(calls) == 2


def test_crtsh_allows_at_most_one_retry(monkeypatch):
    from rangus.modules import subdomains

    seen = {}

    def fake_json(url, retries=None, timeout=None, headers=None):
        seen["retries"] = retries
        return []

    monkeypatch.setattr(subdomains, "fetch_json", fake_json)
    subdomains._crtsh_cache.clear()
    subdomains.crtsh_identities("retry-cap.test")
    assert seen["retries"] == 2  # 2 attempts = 1 retry
