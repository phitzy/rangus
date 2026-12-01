"""Tests for --diff mode. No network."""

import json
from datetime import datetime, timezone

import pytest
from typer.testing import CliRunner

from rangus.cli import app
from rangus.core.models import EmailResult, ReconReport, SubdomainResult
from rangus.modules import emails as emails_mod
from rangus.modules import subdomains as subdomains_mod
from rangus.utils.diff import BaselineError, diff_reports, load_baseline
from rangus.utils.output import to_json

runner = CliRunner()


def subs(*names):
    return [SubdomainResult(subdomain=n, source="crt.sh") for n in names]


def mails(*addrs):
    return [EmailResult(email=a, source="duckduckgo") for a in addrs]


OLD_TIME = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)


def baseline_file(tmp_path, **kwargs):
    report = ReconReport(target="example.com", generated_at=OLD_TIME, **kwargs)
    path = tmp_path / "state.json"
    to_json(report, path=path)
    return path


# --- diff_reports ----------------------------------------------------------------


def test_diff_finds_new_and_removed():
    old = ReconReport(target="example.com", subdomains=subs("a.example.com", "b.example.com"))
    new = ReconReport(target="example.com", subdomains=subs("b.example.com", "c.example.com"))
    d = diff_reports(old, new, ["subdomains"])
    assert [s.subdomain for s in d.new_subdomains] == ["c.example.com"]
    assert d.removed_subdomains == ["a.example.com"]


def test_diff_without_baseline_marks_everything_new():
    new = ReconReport(target="example.com", subdomains=subs("a.example.com"))
    d = diff_reports(None, new, ["subdomains"])
    assert not d.has_baseline
    assert d.new_count == 1
    assert "No baseline" in d.summary()


def test_diff_ignores_sections_that_were_not_run():
    old = ReconReport(
        target="example.com", subdomains=subs("a.example.com"), emails=mails("x@example.com")
    )
    new = ReconReport(target="example.com", subdomains=subs("a.example.com"))
    d = diff_reports(old, new, ["subdomains"])
    assert d.removed_emails == []  # the email module didn't run, so nothing is "gone"
    assert d.removed_count == 0


def test_new_only_report_keeps_metadata():
    new = ReconReport(target="example.com", subdomains=subs("a.example.com"), notes=["n"])
    d = diff_reports(None, new, ["subdomains"])
    shown = d.new_only_report(new)
    assert shown.target == "example.com"
    assert shown.notes == ["n"]


# --- load_baseline -----------------------------------------------------------------


def test_load_baseline_missing_file_is_none(tmp_path):
    assert load_baseline(tmp_path / "nope.json", "example.com") is None


def test_load_baseline_rejects_other_target(tmp_path):
    path = baseline_file(tmp_path)
    with pytest.raises(BaselineError, match="example.com"):
        load_baseline(path, "other.org")


def test_load_baseline_rejects_non_report(tmp_path):
    path = tmp_path / "junk.json"
    path.write_text("api.example.com\n", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(path, "example.com")


# --- CLI -------------------------------------------------------------------------------


@pytest.fixture
def current(monkeypatch):
    """Set what the next run will 'discover'."""
    state = {"subs": [], "emails": [], "emails_blocked": False}

    def fake_subs(domain, verbose=True):
        return list(state["subs"])

    def fake_emails(domain, **kwargs):
        if state["emails_blocked"]:
            raise emails_mod.SearchBlockedError("blocked")
        return list(state["emails"])

    monkeypatch.setattr(subdomains_mod, "run", fake_subs)
    monkeypatch.setattr(emails_mod, "run", fake_emails)
    return state


def test_cli_diff_plain_prints_only_new(current, tmp_path):
    path = baseline_file(tmp_path, subdomains=subs("a.example.com", "b.example.com"))
    current["subs"] = subs("b.example.com", "c.example.com")
    result = runner.invoke(app, ["subdomains", "example.com", "-f", "plain", "--diff", str(path)])
    assert result.exit_code == 0, result.output
    assert result.stdout == "c.example.com\n"
    assert "1 new / 1 gone subdomains" in result.stderr


def test_cli_monitoring_loop_updates_baseline(current, tmp_path):
    path = tmp_path / "state.json"
    args = ["subdomains", "example.com", "-f", "plain", "--diff", str(path), "-o", str(path)]

    current["subs"] = subs("a.example.com")
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert first.stdout == "a.example.com\n"  # first run: everything is new
    assert "No baseline" in first.stderr

    current["subs"] = subs("a.example.com", "b.example.com")
    second = runner.invoke(app, args)
    assert second.stdout == "b.example.com\n"

    third = runner.invoke(app, args)
    assert third.exit_code == 0, third.output
    assert third.stdout == ""  # nothing changed

    # Even with -f plain, the baseline file is saved as JSON so it can be re-read.
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert [s["subdomain"] for s in saved["subdomains"]] == ["a.example.com", "b.example.com"]


def test_cli_diff_table_says_nothing_new(current, tmp_path):
    path = baseline_file(tmp_path, subdomains=subs("a.example.com"))
    current["subs"] = subs("a.example.com")
    result = runner.invoke(app, ["subdomains", "example.com", "--diff", str(path), "-q"])
    assert result.exit_code == 0, result.output
    assert "Nothing new" in result.stderr


def test_cli_diff_bad_baseline_exits_1(current, tmp_path):
    path = baseline_file(tmp_path)
    result = runner.invoke(app, ["subdomains", "other.org", "--diff", str(path)])
    assert result.exit_code == 1
    assert "Bad --diff file" in result.stderr


def test_cli_recon_blocked_emails_are_carried_over(current, tmp_path):
    path = baseline_file(
        tmp_path, subdomains=subs("a.example.com"), emails=mails("x@example.com")
    )
    current["subs"] = subs("a.example.com", "b.example.com")
    current["emails_blocked"] = True
    result = runner.invoke(
        app, ["recon", "example.com", "-f", "json", "-q", "--diff", str(path), "-o", str(path)]
    )
    assert result.exit_code == 0, result.output

    shown = json.loads(result.stdout)
    assert [s["subdomain"] for s in shown["subdomains"]] == ["b.example.com"]
    assert shown["emails"] == []  # blocked module: not reported as new or gone

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert [e["email"] for e in saved["emails"]] == ["x@example.com"]  # kept for next run
    assert any("emails blocked" in n for n in saved["notes"])