"""Tests for the certs / wayback email sources and importing saved Google pages."""

import httpx
import pytest
from typer.testing import CliRunner

from rangus.cli import app
from rangus.modules import emails, subdomains
from rangus.utils.http import HTTPError
from rangus.utils.saved_pages import find_pages, google_query, read_page

runner = CliRunner()

BLOCKED_PAGE = '<div class="anomaly-modal">bots use DuckDuckGo too</div>'


@pytest.fixture
def world(monkeypatch):
    """
    Stub every email source:
      state["certs"]   – crt.sh identities (list) or an exception
      state["wayback"] – {path: html | exception}; missing paths are "never archived"
      state["cdx"]     – None: the CDX index lists exactly the paths in state["wayback"];
                         an exception: the index lookup fails with it
      state["ddg"]     – list of DuckDuckGo pages, consumed in order
    """
    state = {
        "certs": [], "wayback": {}, "cdx": None, "ddg": [], "ddg_calls": [], "wayback_calls": [],
        "cdx_calls": [],
    }

    def certs(domain):
        if isinstance(state["certs"], Exception):
            raise state["certs"]
        return state["certs"]

    def fetch(url, retries=None, timeout=None):
        if "/cdx/search/" in url:
            state["cdx_calls"].append(url)
            if isinstance(state["cdx"], Exception):
                raise state["cdx"]
            keys = "".join(f"com,example)/{p}\n" for p in state["wayback"])
            return httpx.Response(200, text=keys, request=httpx.Request("GET", url))
        state["wayback_calls"].append(url)
        path = url.split("/", 8)[-1]  # .../web/3id_/https://example.com/<path>
        value = state["wayback"].get(path)
        if value is None:
            raise HTTPError("404 Not Found", 404)
        if isinstance(value, Exception):
            raise value
        content_type = "application/pdf" if path.endswith(".pdf") else "text/html"
        snapshot = f"https://web.archive.org/web/20260101000000id_/https://example.com/{path}"
        return httpx.Response(
            200,
            text=value,
            headers={"content-type": content_type},
            request=httpx.Request("GET", snapshot),
        )

    def ddg(query):
        state["ddg_calls"].append(query)
        return state["ddg"].pop(0) if state["ddg"] else '<div class="no-results"></div>'

    monkeypatch.setattr(subdomains, "crtsh_identities", certs)
    monkeypatch.setattr(emails, "fetch", fetch)
    monkeypatch.setattr(emails, "_search_duckduckgo", ddg)
    monkeypatch.setattr(emails, "polite_delay", lambda: None)
    return state


# --- certs ---------------------------------------------------------------------------


def test_certs_source_keeps_only_target_emails(world):
    world["certs"] = ["www.example.com", "Jane@Example.com", "bob@alum.example.com", "x@other.org"]
    results = emails.run("example.com", sources=["certs"], verbose=False)
    assert [(r.email, r.source) for r in results] == [
        ("jane@example.com", "certs"),
        ("bob@alum.example.com", "certs"),
    ]
    assert results[0].url == "https://crt.sh/?q=%25.example.com"


def test_crtsh_is_downloaded_once_for_subdomains_and_emails(monkeypatch):
    calls = []

    def fake_json(url, retries=None, timeout=None):
        calls.append(url)
        return [{"name_value": "www.example.com\njane@example.com"}]

    monkeypatch.setattr(subdomains, "fetch_json", fake_json)
    assert subdomains._from_crtsh("example.com") == {"www.example.com"}
    assert emails._from_certs("example.com")[0][0] == "jane@example.com"
    assert len(calls) == 1


def test_crtsh_failures_are_not_cached(monkeypatch):
    answers = [RuntimeError("502"), [{"name_value": "a.example.com"}]]

    def fake_json(url, retries=None, timeout=None):
        value = answers.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(subdomains, "fetch_json", fake_json)
    with pytest.raises(RuntimeError):
        subdomains.crtsh_identities("example.com")
    assert subdomains.crtsh_identities("example.com") == ["a.example.com"]


# --- wayback -------------------------------------------------------------------------


def test_wayback_extracts_from_archived_pages_with_snapshot_url(world):
    world["wayback"] = {
        "contact": '<a href="mailto:info@example.com">Mail us</a>',
        ".well-known/security.txt": "Contact: mailto:security@example.com",
    }
    results = emails.run("example.com", sources=["wayback"], verbose=False)
    assert [r.email for r in results] == ["info@example.com", "security@example.com"]
    assert results[0].source == "wayback"
    assert results[0].url.endswith("id_/https://example.com/contact")
    # One index query, then only the two archived pages.
    assert len(world["cdx_calls"]) == 1
    assert len(world["wayback_calls"]) == 2
    assert all("/web/3id_/https://example.com/" in u for u in world["wayback_calls"])


def test_wayback_never_archived_is_empty_not_failure(world):
    assert emails.run("example.com", sources=["wayback"], verbose=False) == []
    assert world["wayback_calls"] == []  # the index said nothing was archived


def test_wayback_index_query_matches_only_the_listed_paths(world):
    import re
    import urllib.parse

    emails._archived_paths("www.example.com")
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(world["cdx_calls"][0]).query)
    assert query["url"] == ["www.example.com/"] and query["matchType"] == ["prefix"]
    pattern = next(f for f in query["filter"] if f.startswith("urlkey:"))[len("urlkey:"):]
    for key in ("com,example)/", "com,example)/contact", "com,example)/contact/",
                "com,example)/.well-known/security.txt"):
        assert re.fullmatch(pattern, key), key
    for key in ("com,example)/blog", "com,example)/contact?x=1", "com,example,sub)/contact",
                "com,example)/securityxtxt"):
        assert not re.fullmatch(pattern, key), key


def test_wayback_index_lists_paths_with_trailing_slash(world, monkeypatch):
    listing = "com,example)/\ncom,example)/team/\ncom,example)/blog\n"
    monkeypatch.setattr(
        emails, "fetch", lambda url, retries=None, timeout=None: httpx.Response(200, text=listing)
    )
    assert emails._archived_paths("example.com") == ["", "team"]


def test_wayback_down_is_a_failure(world):
    world["wayback"] = {p: HTTPError("503", 503) for p in emails.WAYBACK_PATHS}
    with pytest.raises(RuntimeError, match="all email sources failed"):
        emails.run("example.com", sources=["wayback"], verbose=False)


def test_wayback_stops_after_consecutive_failures(world, monkeypatch):
    monkeypatch.setattr(emails, "_WAYBACK_WORKERS", 1)  # deterministic order
    world["cdx"] = HTTPError("Failed after 2 attempts: timed out")
    world["wayback"] = {p: HTTPError("timed out") for p in emails.WAYBACK_PATHS}
    with pytest.raises(RuntimeError, match="Wayback Machine unavailable"):
        emails._from_wayback("example.com")
    assert len(world["wayback_calls"]) == emails._WAYBACK_MAX_CONSECUTIVE_FAILURES


def test_wayback_index_down_falls_back_to_single_attempts(world, monkeypatch):
    seen = []
    real = emails._wayback_snapshot
    monkeypatch.setattr(
        emails, "_wayback_snapshot", lambda d, p, retries=3: (seen.append(retries), real(d, p, retries))[1]
    )
    world["cdx"] = HTTPError("503", 503)
    world["wayback"] = {"contact": "info@example.com"}
    results = emails.run("example.com", sources=["wayback"], verbose=False)
    assert [r.email for r in results] == ["info@example.com"]
    assert len(world["wayback_calls"]) == len(emails.WAYBACK_PATHS)  # 404s don't count as failures
    assert set(seen) == {1}


def test_wayback_isolated_failures_keep_going(world, monkeypatch):
    monkeypatch.setattr(emails, "_WAYBACK_WORKERS", 1)
    paths = emails.WAYBACK_PATHS
    world["wayback"] = {p: (HTTPError("503", 503) if i % 2 else f"x{i}@example.com")
                        for i, p in enumerate(paths)}
    pages = emails._from_wayback("example.com")
    assert len(pages) == (len(paths) + 1) // 2
    assert len(world["wayback_calls"]) == len(paths)


def test_wayback_skips_non_text_snapshots(world):
    assert emails._wayback_snapshot("example.com", "missing") is None
    world["wayback"] = {"x.pdf": "jane@example.com"}
    assert emails._wayback_snapshot("example.com", "x.pdf") is None


# --- run(): combining sources --------------------------------------------------------


def test_sources_are_credited_in_fixed_order(world):
    world["certs"] = ["shared@example.com"]
    world["wayback"] = {"contact": "shared@example.com and web@example.com"}
    world["ddg"] = ['<div class="result__snippet">shared@example.com ddg@example.com</div>']
    results = emails.run("example.com", max_dorks=1, verbose=True)
    assert [(r.email, r.source) for r in results] == [
        ("shared@example.com", "certs"),
        ("web@example.com", "wayback"),
        ("ddg@example.com", "duckduckgo"),
    ]


def test_duckduckgo_skipped_once_limit_reached(world):
    world["certs"] = ["a@example.com", "b@example.com"]
    results = emails.run("example.com", limit=2, verbose=False)
    assert len(results) == 2
    assert world["ddg_calls"] == []


def test_duckduckgo_block_is_harmless_when_others_found_something(world):
    world["certs"] = ["a@example.com"]
    world["ddg"] = [BLOCKED_PAGE]
    results = emails.run("example.com", verbose=False)
    assert [r.email for r in results] == ["a@example.com"]


def test_nothing_found_and_duckduckgo_blocked_raises_blocked(world):
    world["ddg"] = [BLOCKED_PAGE]
    with pytest.raises(emails.SearchBlockedError):
        emails.run("example.com", verbose=False)


def test_nothing_found_without_failures_is_just_empty(world):
    assert emails.run("example.com", max_dorks=1, verbose=False) == []


def test_unknown_or_empty_sources_rejected(world):
    with pytest.raises(ValueError):
        emails.run("example.com", sources=["google"], verbose=False)


# --- Saved Google pages ----------------------------------------------------------------

GOOGLE_HTML = """<html><head><title>site:example.com &quot;@example.com&quot; - Google Search</title></head>
<body><div class="VwiC3b">Email <em>jane</em>@<em>example.com</em> or sales@example.com.
Partner: x@other.org</div></body></html>"""

MHTML = (
    "From: <Saved by Blink>\r\n"
    "Subject: site:example.com staff - Google Search\r\n"
    "MIME-Version: 1.0\r\n"
    'Content-Type: multipart/related; type="text/html"; boundary="----B"\r\n'
    "\r\n"
    "------B\r\n"
    "Content-Type: text/html\r\n"
    "Content-Transfer-Encoding: quoted-printable\r\n"
    "\r\n"
    "<html><head><title>site:example.com staff - Google Search</title></head>"
    "<body>Write to press=40example.com or bo=\r\nb@example.com</body></html>\r\n"
    "------B--\r\n"
)


def test_google_query_from_title():
    assert google_query(GOOGLE_HTML) == 'site:example.com "@example.com"'
    assert google_query("<title>Contact us - Example Corp</title>") is None
    assert google_query("no title here") is None


def test_read_page_decodes_mhtml(tmp_path):
    path = tmp_path / "page.mhtml"
    path.write_bytes(MHTML.encode())
    text = read_page(path)
    assert "press@example.com" in text
    assert "bob@example.com" in text  # quoted-printable soft line break undone


def test_find_pages_recurses_and_filters(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in ("a.html", "sub/b.mhtml", "notes.md", "c.HTM"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    names = [p.name for p in find_pages([tmp_path])]
    assert names == ["a.html", "c.HTM", "b.mhtml"]
    with pytest.raises(FileNotFoundError):
        find_pages([tmp_path / "missing"])


def test_from_saved_pages(tmp_path):
    (tmp_path / "1.html").write_text(GOOGLE_HTML, encoding="utf-8")
    (tmp_path / "2.mhtml").write_bytes(MHTML.encode())
    (tmp_path / "3.html").write_text("<title>Team</title> ceo@example.com", encoding="utf-8")
    results = emails.from_saved_pages("example.com", [tmp_path], verbose=False)
    assert [(r.email, r.source) for r in results] == [
        ("jane@example.com", "google"),
        ("sales@example.com", "google"),
        ("press@example.com", "google"),
        ("bob@example.com", "google"),
        ("ceo@example.com", "import"),
    ]
    assert results[0].dork == 'site:example.com "@example.com"'
    assert results[0].url.endswith("1.html")


# --- CLI -------------------------------------------------------------------------------


def test_cli_import(world, tmp_path):
    (tmp_path / "1.html").write_text(GOOGLE_HTML, encoding="utf-8")
    result = runner.invoke(app, ["e", "example.com", "-i", str(tmp_path), "-f", "plain", "-q"])
    assert result.exit_code == 0, result.output
    assert result.stdout == "jane@example.com\nsales@example.com\n"
    assert world["ddg_calls"] == [] and world["wayback_calls"] == []  # import is offline


def test_cli_import_missing_path(tmp_path):
    result = runner.invoke(app, ["emails", "example.com", "--import", str(tmp_path / "nope")])
    assert result.exit_code == 1
    assert "does not exist" in result.stderr


def test_cli_show_dorks_prints_google_links():
    result = runner.invoke(app, ["emails", "example.com", "-s"])
    assert result.exit_code == 0
    assert "https://www.google.com/search?q=site%3Aexample.com" in result.stdout
    assert 'intext:"@example.com"' in result.stdout  # Google-only dorks included
    assert "--import" in result.stderr


def test_cli_sources_option(world):
    world["certs"] = ["a@example.com"]
    world["wayback"] = {"contact": "w@example.com"}
    result = runner.invoke(app, ["emails", "example.com", "--sources", "wayback", "-f", "plain", "-q"])
    assert result.stdout == "w@example.com\n"

    bad = runner.invoke(app, ["emails", "example.com", "--sources", "certs,google"])
    assert bad.exit_code == 1
    assert "google" in bad.stderr


def test_cli_blocked_with_nothing_found_exits_2(world):
    world["ddg"] = [BLOCKED_PAGE]
    result = runner.invoke(app, ["emails", "example.com", "-q"])
    assert result.exit_code == 2
    assert "--show-dorks" in result.stderr
