"""Tests for --format output (table / json / csv / plain). No network."""

import csv
import io
import json

import pytest
from typer.testing import CliRunner

from rangus.cli import app
from rangus.core.models import EmailResult, ReconReport, SubdomainResult
from rangus.modules import emails as emails_mod
from rangus.modules import subdomains as subdomains_mod
from rangus.utils.output import OutputFormat, render, to_csv, to_plain

runner = CliRunner()

SUBS = [
    SubdomainResult(subdomain="api.example.com", source="crt.sh"),
    SubdomainResult(subdomain="www.example.com", source="hackertarget"),
]
EMAILS = [
    EmailResult(email="jane@example.com", source="duckduckgo", dork='site:example.com "@x"'),
]


@pytest.fixture
def stub_sources(monkeypatch):
    """Make both modules return fixed results, printing progress like the real ones."""

    def fake_subs(domain, verbose=True):
        subdomains_mod.console.print("  • Querying crt.sh ...")
        return list(SUBS)

    def fake_emails(domain, **kwargs):
        emails_mod.console.print("  • [1/1] some dork")
        return list(EMAILS)

    monkeypatch.setattr(subdomains_mod, "run", fake_subs)
    monkeypatch.setattr(emails_mod, "run", fake_emails)


# --- Renderers ---------------------------------------------------------------------


def test_to_plain_is_one_value_per_line():
    report = ReconReport(target="example.com", subdomains=SUBS, emails=EMAILS)
    assert to_plain(report) == "api.example.com\nwww.example.com\njane@example.com\n"


def test_to_plain_empty_report_is_empty_string():
    assert to_plain(ReconReport(target="example.com")) == ""


def test_to_csv_has_header_and_typed_rows():
    report = ReconReport(target="example.com", subdomains=SUBS, emails=EMAILS)
    rows = list(csv.DictReader(io.StringIO(to_csv(report))))
    assert [r["type"] for r in rows] == ["subdomain", "subdomain", "email"]
    assert rows[0]["value"] == "api.example.com"
    assert rows[2]["dork"] == 'site:example.com "@x"'  # quotes survive CSV escaping
    assert rows[2]["first_seen"]  # emails carry a timestamp


def test_render_json_round_trips():
    report = ReconReport(target="example.com", subdomains=SUBS)
    data = json.loads(render(report, OutputFormat.json))
    assert data["target"] == "example.com"
    assert [s["subdomain"] for s in data["subdomains"]] == ["api.example.com", "www.example.com"]


# --- CLI -----------------------------------------------------------------------------


def test_cli_plain_stdout_contains_only_results(stub_sources):
    result = runner.invoke(app, ["subdomains", "example.com", "-f", "plain"])
    assert result.exit_code == 0, result.output
    # stdout is clean enough to pipe; progress went to stderr
    assert result.stdout == "api.example.com\nwww.example.com\n"
    assert "Querying crt.sh" in result.stderr


def test_cli_json_stdout_is_valid_json(stub_sources):
    result = runner.invoke(app, ["recon", "example.com", "--format", "json", "-q"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert len(data["subdomains"]) == 2
    assert len(data["emails"]) == 1


def test_cli_json_flag_is_shortcut_for_format_json(stub_sources):
    result = runner.invoke(app, ["emails", "example.com", "--json", "-q"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["emails"][0]["email"] == "jane@example.com"


def test_cli_csv_to_file(stub_sources, tmp_path):
    out = tmp_path / "subs.csv"
    result = runner.invoke(app, ["subdomains", "example.com", "-f", "csv", "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert result.stdout == ""  # with -o and no --diff, results only go to the file
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert [r["value"] for r in rows] == ["api.example.com", "www.example.com"]


def test_cli_table_with_output_saves_json(stub_sources, tmp_path):
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["subdomains", "example.com", "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert json.loads(out.read_text(encoding="utf-8"))["target"] == "example.com"


def test_cli_table_prints_results(stub_sources):
    result = runner.invoke(app, ["recon", "example.com", "-q"])
    assert result.exit_code == 0, result.output
    assert "api.example.com" in result.stdout
    assert "jane@example.com" in result.stdout


def test_cli_rejects_unknown_format(stub_sources):
    result = runner.invoke(app, ["subdomains", "example.com", "-f", "xml"])
    assert result.exit_code != 0