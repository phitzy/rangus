"""
Compare a new recon run against an earlier report.

Typical monitoring loop:

    rangus subdomains example.com --diff state.json -o state.json

Each run prints only what is new since the saved report, then saves the
full current results as the baseline for the next run.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from rangus.core.models import EmailResult, ReconReport, SubdomainResult

SECTIONS = ("subdomains", "emails")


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
        report = ReconReport.model_validate_json(p.read_text(encoding="utf-8"))
    except (ValidationError, ValueError) as exc:
        raise BaselineError(f"{p} is not a rangus JSON report: {exc}") from exc
    if report.target.lower() != target.lower():
        raise BaselineError(
            f"{p} is a report for {report.target}, not {target}"
        )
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
    secs = tuple(s for s in SECTIONS if s in set(sections))
    result = ReportDiff(
        baseline_at=baseline.generated_at if baseline else None, sections=secs
    )

    if "subdomains" in secs:
        old = {s.subdomain for s in baseline.subdomains} if baseline else set()
        cur = {s.subdomain for s in current.subdomains}
        result.new_subdomains = [s for s in current.subdomains if s.subdomain not in old]
        result.removed_subdomains = sorted(old - cur)

    if "emails" in secs:
        old = {e.email for e in baseline.emails} if baseline else set()
        cur = {e.email for e in current.emails}
        result.new_emails = [e for e in current.emails if e.email not in old]
        result.removed_emails = sorted(old - cur)

    return result