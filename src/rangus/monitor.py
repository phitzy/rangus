"""
Scheduled monitoring: run recon for every target in a TOML config, report
only what is new since the last run, and keep one baseline file per target.

    rangus monitor rangus.toml

Scheduling is left to cron / Task Scheduler, or `--every 6h` for a simple
foreground loop.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape

from rangus.core import keys
from rangus.core.models import ReconReport
from rangus.modules import recon
from rangus.utils.diff import BaselineError, ReportDiff, diff_reports, load_baseline
from rangus.utils.domain import normalize_domain
from rangus.utils.http import post_json
from rangus.utils.output import OutputFormat, write_report
from rangus.utils.rate_limit import polite_delay

console = Console(stderr=True)

DEFAULT_STATE_DIR = "~/.rangus/state"

EXAMPLE_CONFIG = """\
# rangus monitor config. Run with:  rangus monitor rangus.toml

[defaults]
modules   = ["subdomains"]     # "subdomains" and/or "emails" (emails get blocked faster)
state_dir = "~/.rangus/state"  # one baseline JSON per target; relative paths are
                               # resolved against this file's folder
webhook   = ""                 # optional Discord / Slack webhook for new findings
limit     = 40                 # max emails per target
max_dorks = 3                  # email dorks per target

[[target]]
domain = "example.com"

# Optional API keys for extra sources (see: rangus keys list). Prefer
# `rangus keys set <service>`, which keeps keys out of files; here, use
# "env:VARIABLE" to read a key from an environment variable.
# [keys]
# virustotal = "env:VT_API_KEY"

# [[target]]
# domain    = "example.org"
# modules   = ["subdomains", "emails"]
# max_dorks = 2
"""

# Keys allowed in [defaults] and in each [[target]] (plus `domain` there).
_TARGET_KEYS = {"modules", "webhook", "limit", "max_dorks"}
_DEFAULT_KEYS = _TARGET_KEYS | {"state_dir"}


class ConfigError(ValueError):
    """The monitor config file is missing or invalid."""


@dataclass(frozen=True)
class Target:
    domain: str
    modules: tuple[str, ...] = ("subdomains",)
    webhook: str = ""
    limit: int = 40
    max_dorks: int = 3


@dataclass(frozen=True)
class MonitorConfig:
    state_dir: Path
    targets: tuple[Target, ...]
    keys: dict[str, str] = field(default_factory=dict)  # from the optional [keys] table


@dataclass
class TargetResult:
    target: Target
    diff: ReportDiff | None = None  # None when the target couldn't be run at all
    error: str = ""

    @property
    def new_count(self) -> int:
        return self.diff.new_count if self.diff else 0


# --- Config ----------------------------------------------------------------------------


def _check_keys(table: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _build_target(raw: dict[str, Any], defaults: dict[str, Any], where: str) -> Target:
    _check_keys(raw, _TARGET_KEYS | {"domain"}, where)
    merged = {**defaults, **raw}
    merged.pop("state_dir", None)

    try:
        domain = normalize_domain(str(merged.pop("domain", "")))
    except ValueError as exc:
        raise ConfigError(f"{where}: {exc}") from None

    modules = merged.get("modules", ["subdomains"])
    if (
        not isinstance(modules, list)
        or not modules
        or not set(modules) <= set(recon.MODULES)
    ):
        raise ConfigError(f"{where}: modules must be a list of {', '.join(recon.MODULES)}")
    merged["modules"] = tuple(m for m in recon.MODULES if m in modules)

    for key in ("limit", "max_dorks"):
        value = merged.get(key)
        if value is not None and (not isinstance(value, int) or value < 1):
            raise ConfigError(f"{where}: {key} must be a whole number of at least 1")
    if not isinstance(merged.get("webhook", ""), str):
        raise ConfigError(f"{where}: webhook must be a string")

    return Target(domain=domain, **merged)


def load_config(path: str | Path) -> MonitorConfig:
    """Read and validate a monitor config. Raises ConfigError with a readable message."""
    p = Path(path)
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(
            f"{p} not found (create one with: rangus monitor {p} --init)"
        ) from None
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{p}: {exc}") from None

    _check_keys(data, {"defaults", "target", "keys"}, str(p))
    raw_keys = data.get("keys", {})
    if not isinstance(raw_keys, dict):
        raise ConfigError("[keys] must be a table")
    try:
        api_keys = keys.resolve_config_keys(raw_keys)
    except ValueError as exc:
        raise ConfigError(f"[keys]: {exc}") from None

    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ConfigError("[defaults] must be a table")
    _check_keys(defaults, _DEFAULT_KEYS, "[defaults]")

    raw_targets = data.get("target", [])
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ConfigError(f"{p}: add at least one [[target]] with a domain")

    targets = tuple(
        _build_target(t, defaults, f"target #{i}") for i, t in enumerate(raw_targets, 1)
    )
    seen: set[str] = set()
    for t in targets:
        if t.domain in seen:
            raise ConfigError(f"{t.domain} is listed more than once")
        seen.add(t.domain)

    state_dir = Path(str(defaults.get("state_dir", DEFAULT_STATE_DIR))).expanduser()
    if not state_dir.is_absolute():
        state_dir = p.parent / state_dir
    return MonitorConfig(state_dir=state_dir, targets=targets, keys=api_keys)


def write_example_config(path: str | Path) -> None:
    """Create a commented starter config. Refuses to overwrite an existing file."""
    p = Path(path)
    if p.exists():
        raise ConfigError(f"{p} already exists; not overwriting it")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(EXAMPLE_CONFIG, encoding="utf-8")


# --- Intervals -------------------------------------------------------------------------

_INTERVAL_RE = re.compile(r"(\d+)\s*([smhd]?)")
_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
MIN_INTERVAL = 60


def parse_interval(text: str) -> int:
    """'90' / '30m' / '6h' / '1d' -> seconds. Raises ValueError below MIN_INTERVAL."""
    m = _INTERVAL_RE.fullmatch(text.strip().lower())
    if not m:
        raise ValueError(f"invalid interval {text!r} (use e.g. 30m, 6h, 1d)")
    seconds = int(m.group(1)) * _UNIT_SECONDS[m.group(2)]
    if seconds < MIN_INTERVAL:
        raise ValueError(f"interval must be at least {MIN_INTERVAL} seconds")
    return seconds


# --- Running ---------------------------------------------------------------------------


def state_path(config: MonitorConfig, domain: str) -> Path:
    return config.state_dir / f"{domain}.json"


def run_target(config: MonitorConfig, target: Target, verbose: bool = True) -> TargetResult:
    """Run one target, save its new baseline, and return what changed."""
    path = state_path(config, target.domain)
    try:
        baseline = load_baseline(path, target.domain)
    except BaselineError as exc:
        return TargetResult(target, error=f"bad state file: {exc}")

    report, sections = recon.run(
        target.domain,
        target.modules,
        limit=target.limit,
        max_dorks=target.max_dorks,
        baseline=baseline,
        verbose=verbose,
    )
    diff = diff_reports(baseline, report, sections)

    try:
        write_report(report, path, OutputFormat.json)
    except OSError as exc:
        return TargetResult(target, diff, error=f"could not save {path}: {exc}")

    error = "" if sections else "every module failed"
    return TargetResult(target, diff, error=error)


def webhook_message(result: TargetResult, max_items: int = 25) -> str:
    """Short plain-text summary of one target's new findings, for chat webhooks."""
    diff = result.diff
    assert diff is not None
    domain = result.target.domain
    if not diff.has_baseline:
        return f"rangus: started monitoring {domain} ({diff.new_count} results in baseline)"

    items = [f"+ {s.subdomain}" for s in diff.new_subdomains]
    items += [f"+ {e.email}" for e in diff.new_emails]
    shown = items[:max_items]
    if len(items) > max_items:
        shown.append(f"... and {len(items) - max_items} more")
    return f"rangus: {diff.new_count} new for {domain}\n" + "\n".join(shown)


def notify(result: TargetResult) -> None:
    """Send new findings to the target's webhook, if it has one. Never raises."""
    if not (result.target.webhook and result.diff and result.new_count):
        return
    text = webhook_message(result)[:1900]  # Discord's limit is 2000 characters
    try:
        # Discord reads `content`, Slack reads `text`; each ignores the other.
        post_json(result.target.webhook, {"content": text, "text": text})
    except Exception as exc:
        console.print(f"  [yellow]webhook failed: {escape(str(exc))}[/yellow]")


def run_once(config: MonitorConfig, verbose: bool = True) -> list[TargetResult]:
    """Run every target once and return their results (in config order)."""
    with keys.config_keys(config.keys):
        return [
            _run_one(config, target, i, verbose) for i, target in enumerate(config.targets, 1)
        ]


def _run_one(config: MonitorConfig, target: Target, i: int, verbose: bool) -> TargetResult:
    """Run target number `i`, print its summary and send its webhook."""
    if i > 1 and "emails" in target.modules:
        polite_delay()  # don't hit the search engine back to back across targets
    console.print(
        f"\n[bold cyan]→[/bold cyan] [{i}/{len(config.targets)}] [bold]{target.domain}[/bold]"
        f" [dim]({', '.join(target.modules)})[/dim]"
    )
    result = run_target(config, target, verbose=verbose)
    if result.error:
        console.print(f"  [red]{escape(result.error)}[/red]")
    if result.diff:
        console.print(f"  [bold]Diff:[/bold] {escape(result.diff.summary())}")
        notify(result)
    return result


def new_only(results: list[TargetResult]) -> list[ReconReport]:
    """One report per target holding just its new results (targets with none are skipped)."""
    return [
        ReconReport(
            target=r.target.domain, subdomains=r.diff.new_subdomains, emails=r.diff.new_emails
        )
        for r in results
        if r.diff and r.new_count
    ]
