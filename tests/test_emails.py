"""Tests for the email module. No network: the search call is stubbed."""

import pytest
from typer.testing import CliRunner

from rangus.cli import app
from rangus.core.config import settings
from rangus.modules import emails
from rangus.utils.dorks import DEFAULT_EMAIL_DORKS, build_email_dorks

# --- Fake DuckDuckGo pages ---------------------------------------------------

RESULTS_PAGE = """
<html><body>
<div class="result results_links results_links_deep web-result">
  <div class="links_main links_deep result__body">
    <a class="result__a" href="https://example.com/contact">Contact us</a>
    <a class="result__snippet" href="https://example.com/contact">
      Reach our team at jane.doe@<b>example</b>.<b>com</b> or
      <b>sales@example.com</b>. Partners: someone@other.org
    </a>
  </div>
</div>
</body></html>
"""

SECOND_PAGE = """
<div class="result__body">
  <a class="result__snippet">Press: press@<b>example.com</b> and again sales@example.com</a>
</div>
"""

NO_RESULTS_PAGE = '<div class="no-results">No  results.</div>'

BLOCKED_PAGE = """
<html><body>
<div class="anomaly-modal__title">Unfortunately, bots use DuckDuckGo too.</div>
<form id="challenge-form" action="/anomaly.js"></form>
</body></html>
"""

UNEXPECTED_PAGE = "<html><body><h1>Something else entirely</h1></body></html>"


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(emails, "polite_delay", lambda: None)


@pytest.fixture(autouse=True)
def quiet_other_sources(monkeypatch):
    """These tests are about DuckDuckGo: certs and wayback answer with nothing."""
    from rangus.modules import subdomains
    from rangus.utils.http import HTTPError

    def not_archived(url, retries=None, timeout=None):
        raise HTTPError("404", 404)

    monkeypatch.setattr(subdomains, "crtsh_identities", lambda domain: [])
    monkeypatch.setattr(emails, "fetch", not_archived)


def stub_pages(monkeypatch, pages):
    """Make each search call return the next page in `pages`."""
    it = iter(pages)
    calls = []

    def fake_search(query):
        calls.append(query)
        page = next(it)
        if isinstance(page, Exception):
            raise page
        return page

    monkeypatch.setattr(emails, "_search_duckduckgo", fake_search)
    return calls


# --- Dorks -------------------------------------------------------------------


def test_build_email_dorks_contains_domain():
    dorks = build_email_dorks("example.com")
    assert len(dorks) > 0
    assert all("example.com" in d for d in dorks)


def test_default_dorks_avoid_google_only_operators():
    assert not any("intext:" in d for d in DEFAULT_EMAIL_DORKS)


def test_custom_dork_templates_override_defaults(monkeypatch):
    monkeypatch.setattr(settings, "dork_templates", ["site:{domain} staff"])
    assert build_email_dorks("example.com") == ["site:example.com staff"]


def test_build_email_dorks_dedupes_and_appends_extra():
    dorks = build_email_dorks("example.com", extra=[DEFAULT_EMAIL_DORKS[0], "{domain} team"])
    assert len(dorks) == len(DEFAULT_EMAIL_DORKS) + 1
    assert dorks[-1] == "example.com team"


# --- check_page --------------------------------------------------------------


def test_check_page_accepts_results_and_no_results_pages():
    emails.check_page(RESULTS_PAGE)
    emails.check_page(NO_RESULTS_PAGE)


def test_check_page_detects_block():
    with pytest.raises(emails.SearchBlockedError):
        emails.check_page(BLOCKED_PAGE)


def test_check_page_detects_unexpected_layout():
    with pytest.raises(emails.UnexpectedPageError):
        emails.check_page(UNEXPECTED_PAGE)


# --- run() -------------------------------------------------------------------


def test_run_extracts_highlighted_emails_and_filters_domain(monkeypatch):
    stub_pages(monkeypatch, [RESULTS_PAGE])
    results = emails.run("example.com", max_dorks=1, verbose=False)
    assert [r.email for r in results] == ["jane.doe@example.com", "sales@example.com"]
    assert all(r.source == "duckduckgo" for r in results)


def test_run_dedupes_across_dorks(monkeypatch):
    stub_pages(monkeypatch, [RESULTS_PAGE, SECOND_PAGE])
    results = emails.run("example.com", max_dorks=2, verbose=False)
    assert [r.email for r in results] == [
        "jane.doe@example.com",
        "sales@example.com",
        "press@example.com",
    ]


def test_run_respects_limit(monkeypatch):
    calls = stub_pages(monkeypatch, [RESULTS_PAGE, SECOND_PAGE])
    results = emails.run("example.com", limit=1, max_dorks=2, verbose=False)
    assert len(results) == 1
    assert len(calls) == 1


def test_run_raises_when_blocked_before_any_results(monkeypatch):
    stub_pages(monkeypatch, [BLOCKED_PAGE])
    with pytest.raises(emails.SearchBlockedError):
        emails.run("example.com", max_dorks=3, verbose=False)


def test_run_returns_partial_results_when_blocked_later(monkeypatch):
    calls = stub_pages(monkeypatch, [RESULTS_PAGE, BLOCKED_PAGE, SECOND_PAGE])
    results = emails.run("example.com", max_dorks=3, verbose=False)
    assert len(results) == 2
    assert len(calls) == 2  # stopped after the block, third dork never sent


def test_run_skips_failed_and_unexpected_pages(monkeypatch):
    stub_pages(monkeypatch, [RuntimeError("timeout"), UNEXPECTED_PAGE, RESULTS_PAGE])
    results = emails.run("example.com", max_dorks=3, verbose=False)
    assert len(results) == 2


def test_run_saves_debug_pages(monkeypatch, tmp_path):
    stub_pages(monkeypatch, [RESULTS_PAGE, BLOCKED_PAGE])
    emails.run("example.com", max_dorks=2, verbose=False, debug_dir=tmp_path)
    saved = sorted(p.name for p in tmp_path.iterdir())
    assert saved == ["dork_01.html", "dork_02.html"]
    # The blocked page is saved too, so it can be inspected
    assert "bots use DuckDuckGo" in (tmp_path / "dork_02.html").read_text(encoding="utf-8")


def test_run_rejects_invalid_domain():
    with pytest.raises(ValueError):
        emails.run("localhost", verbose=False)


# --- CLI ---------------------------------------------------------------------

runner = CliRunner()


def test_cli_reports_block_with_exit_code_2(monkeypatch):
    stub_pages(monkeypatch, [BLOCKED_PAGE])
    result = runner.invoke(app, ["emails", "example.com", "--max-dorks", "1", "-q"])
    assert result.exit_code == 2
    assert "Blocked" in result.output
    assert "No emails found" not in result.output


def test_cli_debug_option_writes_pages(monkeypatch, tmp_path):
    stub_pages(monkeypatch, [RESULTS_PAGE])
    result = runner.invoke(
        app, ["emails", "example.com", "--max-dorks", "1", "-q", "--debug", str(tmp_path)]
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "dork_01.html").exists()
    assert "jane.doe@example.com" in result.output