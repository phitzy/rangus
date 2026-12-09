"""Tests for `rangus monitor`, short command names and short flags."""

import json
import re

import pytest
from typer.testing import CliRunner

from rangus import __version__
from rangus import monitor as monitor_mod
from rangus.cli import app
from rangus.core.models import EmailResult, SubdomainResult
from rangus.modules import emails as emails_mod
from rangus.modules import subdomains as subdomains_mod

runner = CliRunner()


@pytest.fixture
def world(monkeypatch):
    """Fake module results per domain, and capture webhook posts."""
    state = {"subs": {}, "emails": {}, "fail": set(), "posts": []}

    def fake_subs(domain, verbose=True):
        if domain in state["fail"]:
            raise RuntimeError("all subdomain sources failed")
        return [SubdomainResult(subdomain=s, source="crt.sh") for s in state["subs"].get(domain, [])]

    def fake_emails(domain, **kwargs):
        return [EmailResult(email=e, source="duckduckgo") for e in state["emails"].get(domain, [])]

    monkeypatch.setattr(subdomains_mod, "run", fake_subs)
    monkeypatch.setattr(emails_mod, "run", fake_emails)
    monkeypatch.setattr(monitor_mod, "polite_delay", lambda: None)
    monkeypatch.setattr(monitor_mod, "post_json", lambda url, payload: state["posts"].append((url, payload)))
    return state


def write_config(tmp_path, body):
    path = tmp_path / "rangus.toml"
    path.write_text('[defaults]\nstate_dir = "state"\n' + body, encoding="utf-8")
    return path


TWO_TARGETS = """
[[target]]
domain = "example.com"

[[target]]
domain = "Example.ORG"
modules = ["subdomains", "emails"]
webhook = "https://hooks.test/x"
"""


# --- Config ------------------------------------------------------------------------------


def test_load_config_merges_defaults_and_resolves_state_dir(tmp_path):
    cfg = monitor_mod.load_config(write_config(tmp_path, TWO_TARGETS))
    assert cfg.state_dir == tmp_path / "state"
    a, b = cfg.targets
    assert (a.domain, a.modules, a.webhook) == ("example.com", ("subdomains",), "")
    assert (b.domain, b.modules) == ("example.org", ("subdomains", "emails"))
    assert b.webhook == "https://hooks.test/x"


@pytest.mark.parametrize(
    "body, message",
    [
        ("", "at least one [[target]]"),
        ('[[target]]\ndomain = "nope"\n', "Invalid domain"),
        ('[[target]]\ndomain = "a.com"\nmodules = ["dns"]\n', "modules must be"),
        ('[[target]]\ndomain = "a.com"\nlimt = 5\n', "unknown key(s) limt"),
        ('[[target]]\ndomain = "a.com"\nmax_dorks = 0\n', "max_dorks must be"),
        ('[[target]]\ndomain = "a.com"\n[[target]]\ndomain = "A.com"\n', "more than once"),
        ("[[target]\n", "rangus.toml"),
    ],
)
def test_load_config_rejects_bad_configs(tmp_path, body, message):
    with pytest.raises(monitor_mod.ConfigError, match=re.escape(message)):
        monitor_mod.load_config(write_config(tmp_path, body))


def test_example_config_is_valid(tmp_path):
    path = tmp_path / "sub" / "rangus.toml"
    monitor_mod.write_example_config(path)
    assert monitor_mod.load_config(path).targets[0].domain == "example.com"
    with pytest.raises(monitor_mod.ConfigError, match="already exists"):
        monitor_mod.write_example_config(path)


@pytest.mark.parametrize("text, seconds", [("90", 90), ("30m", 1800), ("6h", 21600), ("1d", 86400)])
def test_parse_interval(text, seconds):
    assert monitor_mod.parse_interval(text) == seconds


@pytest.mark.parametrize("text", ["", "5s", "6 hours", "-1h"])
def test_parse_interval_rejects(text):
    with pytest.raises(ValueError):
        monitor_mod.parse_interval(text)


# --- Running -----------------------------------------------------------------------------


def test_monitor_loop_reports_only_new(world, tmp_path):
    config = write_config(tmp_path, TWO_TARGETS)
    args = ["monitor", str(config), "-f", "plain", "-q"]

    world["subs"] = {"example.com": ["a.example.com"], "example.org": ["x.example.org"]}
    world["emails"] = {"example.org": ["jo@example.org"]}
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert first.stdout.split() == ["a.example.com", "x.example.org", "jo@example.org"]
    # First run: one "started monitoring" message, only for the target with a webhook.
    assert len(world["posts"]) == 1
    assert "started monitoring example.org" in world["posts"][0][1]["content"]

    state = json.loads((tmp_path / "state" / "example.com.json").read_text(encoding="utf-8"))
    assert [s["subdomain"] for s in state["subdomains"]] == ["a.example.com"]

    world["subs"]["example.org"].append("new.example.org")
    second = runner.invoke(app, args)
    assert second.stdout == "new.example.org\n"
    assert "1 new for example.org" in world["posts"][1][1]["text"]

    third = runner.invoke(app, args)
    assert third.stdout == ""
    assert len(world["posts"]) == 2  # nothing new -> no webhook


def test_monitor_failed_module_keeps_baseline(world, tmp_path):
    config = write_config(tmp_path, '[[target]]\ndomain = "example.com"\n')
    world["subs"] = {"example.com": ["a.example.com"]}
    runner.invoke(app, ["monitor", str(config), "-q"])

    world["fail"].add("example.com")
    result = runner.invoke(app, ["monitor", str(config), "-q", "-f", "plain"])
    assert result.stdout == ""
    assert "problems with: example.com" in result.stderr
    state = json.loads((tmp_path / "state" / "example.com.json").read_text(encoding="utf-8"))
    assert [s["subdomain"] for s in state["subdomains"]] == ["a.example.com"]

    world["fail"].clear()
    again = runner.invoke(app, ["monitor", str(config), "-q", "-f", "plain"])
    assert again.stdout == ""  # outage didn't make everything "new"


def test_monitor_exit_code_flag(world, tmp_path):
    config = write_config(tmp_path, '[[target]]\ndomain = "example.com"\n')
    world["subs"] = {"example.com": ["a.example.com"]}
    assert runner.invoke(app, ["m", str(config), "-q", "--exit-code"]).exit_code == 3
    assert runner.invoke(app, ["m", str(config), "-q", "--exit-code"]).exit_code == 0


def test_monitor_json_output_is_a_list_per_target(world, tmp_path):
    config = write_config(tmp_path, TWO_TARGETS)
    world["subs"] = {"example.com": ["a.example.com"]}
    result = runner.invoke(app, ["monitor", str(config), "-q", "-j"])
    data = json.loads(result.stdout)
    assert [r["target"] for r in data] == ["example.com"]


def test_monitor_csv_has_one_header(world, tmp_path):
    config = write_config(tmp_path, TWO_TARGETS)
    world["subs"] = {"example.com": ["a.example.com"], "example.org": ["b.example.org"]}
    result = runner.invoke(app, ["monitor", str(config), "-q", "-f", "csv"])
    lines = result.stdout.splitlines()
    assert lines[0].startswith("type,value")
    assert len(lines) == 3


def test_monitor_bad_state_file_is_reported_not_fatal(world, tmp_path):
    config = write_config(tmp_path, TWO_TARGETS)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "example.com.json").write_text("garbage", encoding="utf-8")
    world["subs"] = {"example.org": ["b.example.org"]}
    result = runner.invoke(app, ["monitor", str(config), "-q", "-f", "plain"])
    assert result.exit_code == 0
    assert result.stdout == "b.example.org\n"
    assert "bad state file" in result.stderr


def test_monitor_init_and_missing_config(tmp_path):
    path = tmp_path / "new.toml"
    missing = runner.invoke(app, ["monitor", str(path)])
    assert missing.exit_code == 1
    assert "--init" in missing.stderr
    assert runner.invoke(app, ["monitor", str(path), "--init"]).exit_code == 0
    assert path.exists()


def test_monitor_config_defaults_to_rangus_toml(world, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # The starter config uses ~/.rangus/state; keep that inside tmp_path.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert runner.invoke(app, ["monitor", "--init"]).exit_code == 0
    assert (tmp_path / "rangus.toml").exists()
    world["subs"] = {"example.com": ["a.example.com"]}
    result = runner.invoke(app, ["monitor", "-q", "-f", "plain"])
    assert result.exit_code == 0, result.output
    assert result.stdout == "a.example.com\n"


def test_monitor_bad_interval(tmp_path):
    result = runner.invoke(app, ["monitor", str(tmp_path / "x.toml"), "--every", "5s"])
    assert result.exit_code == 1
    assert "Bad --every" in result.stderr


def test_webhook_message_truncates_long_lists(tmp_path):
    from rangus.utils.diff import ReportDiff

    diff = ReportDiff(baseline_at=None, sections=("subdomains",))
    diff.baseline_at = __import__("datetime").datetime(2026, 1, 1)
    diff.new_subdomains = [SubdomainResult(subdomain=f"h{i}.a.com", source="x") for i in range(30)]
    result = monitor_mod.TargetResult(monitor_mod.Target(domain="a.com"), diff)
    msg = monitor_mod.webhook_message(result)
    assert "30 new for a.com" in msg
    assert "... and 5 more" in msg


# --- Short names and flags ----------------------------------------------------------------


def test_version_flag():
    result = runner.invoke(app, ["-V"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


@pytest.mark.parametrize("alias", ["s", "sub"])
def test_subdomain_aliases(world, alias):
    world["subs"] = {"example.com": ["a.example.com"]}
    result = runner.invoke(app, [alias, "example.com", "-q", "-f", "plain"])
    assert result.exit_code == 0, result.output
    assert result.stdout == "a.example.com\n"


@pytest.mark.parametrize("alias", ["e", "em"])
def test_email_alias_with_short_show_dorks(alias):
    result = runner.invoke(app, [alias, "example.com", "-s"])
    assert result.exit_code == 0
    assert "site:example.com" in result.stdout


def test_bare_domain_runs_recon_with_short_flags(world, tmp_path):
    world["subs"] = {"example.com": ["a.example.com"]}
    state = tmp_path / "s.json"
    result = runner.invoke(app, ["example.com", "-q", "-j", "-n", "2", "-d", str(state)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["subdomains"][0]["subdomain"] == "a.example.com"


@pytest.mark.parametrize("args", [["-h"], ["example.com", "-h"], ["s", "-h"], ["monitor", "-h"]])
def test_short_help_flag(args):
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    assert "Usage:" in result.stdout


def test_aliases_are_hidden_from_help():
    result = runner.invoke(app, ["--help"])
    assert "monitor" in result.stdout
    assert "│ sub " not in result.stdout and "| sub " not in result.stdout


def test_options_before_domain_run_recon(world, tmp_path):
    world["subs"] = {"example.com": ["a.example.com"]}
    result = runner.invoke(app, ["-q", "-j", "example.com", "-d", str(tmp_path / "s.json")])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["subdomains"][0]["subdomain"] == "a.example.com"


@pytest.mark.parametrize("name", ["recon", "r"])
def test_recon_is_no_longer_a_command(name):
    result = runner.invoke(app, [name, "example.com"])
    assert result.exit_code == 2
    assert "No such command" in result.output


def test_mistyped_command_still_suggests():
    result = runner.invoke(app, ["subdomain", "example.com"])
    assert result.exit_code == 2
    assert "subdomains" in result.output
