"""
Compare a new recon run against an earlier report.

Typical monitoring loop:

    rangus subdomains example.com --diff state.json -o state.json

Each run prints only what is new since the saved report, then saves the
full current results as the baseline for the next run.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from rangus.core.models import EmailResult, ReconReport, SubdomainResult

SECTIONS = ("subdomains", "emails")


def _diff_section[T](
    old_items: Sequence[T], cur_items: Sequence[T], key: Callable[[T], str]
) -> tuple[list[T], list[str]]:
    """Return (current items whose key is new, sorted keys that disappeared)."""
    old = {key(x) for x in old_items}
    cur = {key(x) for x in cur_items}
    return [x for x in cur_items if key(x) not in old], sorted(old - cur)


class BaselineError(ValueError):
    """The baseline file exists but can't be used."""


@dataclass
class ReportDiff:
    """What changed between a baseline report and the current one."""

    baseline_at: datetime | None
    sections: tuple[str, ...]
    new_subdomains: list[SubdomainResult] = field(default_factory=list)
    removed_subdomains: list[str] = field(default_factory=list)
    new_emails: list[EmailResult] = field(default_factory=list)
    removed_emails: list[str] = field(default_factory=list)

    @property
    def has_baseline(self) -> bool:
        return self.baseline_at is not None

    @property
    def new_count(self) -> int:
        return len(self.new_subdomains) + len(self.new_emails)

    @property
    def removed_count(self) -> int:
        return len(self.removed_subdomains) + len(self.removed_emails)

    def new_only_report(self, current: ReconReport) -> ReconReport:
        """A copy of `current` that holds only the new results."""
        return current.model_copy(
            update={"subdomains": self.new_subdomains, "emails": self.new_emails}
        )

    def summary(self) -> str:
        if not self.has_baseline:
            return "No baseline yet – every result counts as new."
        when = self.baseline_at.strftime("%Y-%m-%d %H:%M UTC") if self.baseline_at else ""
        parts = []
        if "subdomains" in self.sections:
            parts.append(
                f"{len(self.new_subdomains)} new / {len(self.removed_subdomains)} gone subdomains"
            )
        if "emails" in self.sections:
            parts.append(f"{len(self.new_emails)} new / {len(self.removed_emails)} gone emails")
        return f"Since {when}: " + ", ".join(parts)


def load_baseline(path: str | Path, target: str) -> ReconReport | None:
    """
    Load a previous JSON report.

    Returns None if the file doesn't exist yet (first run of a monitoring loop).
    Raises BaselineError if it isn't a rangus JSON report or is for another target.
    """
    p = Path(path)
    if not p.exists():
        return None
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot read {p}: {exc}") from exc
    try:
        report = ReconReport.model_validate_json(text)
    except (ValidationError, ValueError) as exc:
        raise BaselineError(f"{p} is not a rangus JSON report: {exc}") from exc
    if report.target.strip().lower().rstrip(".") != target.strip().lower().rstrip("."):
        raise BaselineError(f"{p} is a report for {report.target}, not {target}")
    return report


def diff_reports(
    baseline: ReconReport | None,
    current: ReconReport,
    sections: Iterable[str] = SECTIONS,
) -> ReportDiff:
    """
    Compare `current` against `baseline`.

    Only the given `sections` are compared, so a `subdomains` run doesn't
    report every saved email as gone. With no baseline, everything is new.
    """
    wanted = set(sections)
    secs = tuple(s for s in SECTIONS if s in wanted)
    result = ReportDiff(baseline_at=baseline.generated_at if baseline else None, sections=secs)

    if "subdomains" in secs:
        result.new_subdomains, result.removed_subdomains = _diff_section(
            baseline.subdomains if baseline else [],
            current.subdomains,
            lambda s: s.subdomain,
        )

    if "emails" in secs:
        result.new_emails, result.removed_emails = _diff_section(
            baseline.emails if baseline else [], current.emails, lambda e: e.email
        )

    return result