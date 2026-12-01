"""Result formatting: rich terminal tables and JSON / CSV / plain export."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from enum import Enum
from pathlib import Path

from rich.console import Console
from rich.table import Table

from rangus.core.models import EmailResult, ReconReport, SubdomainResult

# Tables are results, so they go to stdout.
console = Console()


class OutputFormat(str, Enum):
    """Formats accepted by --format."""

    table = "table"
    json = "json"
    csv = "csv"
    plain = "plain"


CSV_FIELDS = ["type", "value", "source", "dork", "url", "first_seen", "last_seen"]


# --- Terminal tables -----------------------------------------------------------


def print_emails(emails: Sequence[EmailResult], title: str = "Discovered Emails") -> None:
    table = Table(title=title, show_lines=False)
    table.add_column("Email", style="cyan")
    table.add_column("Source")
    table.add_column("URL", overflow="fold")
    for e in emails:
        table.add_row(e.email, e.source, e.url or "")
    console.print(table)


def print_subdomains(
    subs: Sequence[SubdomainResult], title: str = "Discovered Subdomains"
) -> None:
    table = Table(title=title, show_header=True, header_style="bold")
    table.add_column("#", style="dim", width=4)
    table.add_column("Subdomain", style="green")
    table.add_column("Source", style="dim")
    for i, s in enumerate(subs, 1):
        table.add_row(str(i), s.subdomain, s.source)
    console.print(table)


# --- Machine-readable formats ----------------------------------------------------


def to_json(report: ReconReport, path: str | Path | None = None) -> str:
    data = report.model_dump(mode="json")
    text = json.dumps(data, indent=2)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


def _iso(value: object) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else ""


def to_csv(report: ReconReport) -> str:
    """
    One row per result. Subdomains and emails share a single table,
    told apart by the `type` column, so one file holds a full recon run.
    """
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for s in report.subdomains:
        writer.writerow(
            {
                "type": "subdomain",
                "value": s.subdomain,
                "source": s.source,
                "dork": "",
                "url": "",
                "first_seen": _iso(s.first_seen),
                "last_seen": _iso(s.last_seen),
            }
        )
    for e in report.emails:
        writer.writerow(
            {
                "type": "email",
                "value": e.email,
                "source": e.source,
                "dork": e.dork or "",
                "url": e.url or "",
                "first_seen": _iso(e.first_seen),
                "last_seen": "",
            }
        )
    return buf.getvalue()


def to_plain(report: ReconReport) -> str:
    """One value per line (subdomains, then emails) – made for piping into other tools."""
    lines = [s.subdomain for s in report.subdomains] + [e.email for e in report.emails]
    return "\n".join(lines) + "\n" if lines else ""


def render(report: ReconReport, fmt: OutputFormat) -> str:
    """Render a report as text in a machine-readable format."""
    if fmt is OutputFormat.csv:
        return to_csv(report)
    if fmt is OutputFormat.plain:
        return to_plain(report)
    # JSON is also what `--output` writes when the display format is `table`.
    return to_json(report) + "\n"


def write_report(report: ReconReport, path: str | Path, fmt: OutputFormat) -> None:
    """Write a report to disk. A `table` format is saved as JSON."""
    file_fmt = OutputFormat.json if fmt is OutputFormat.table else fmt
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render(report, file_fmt), encoding="utf-8")


def print_report_tables(report: ReconReport, new_only: bool = False) -> None:
    """Print whichever result tables the report has."""
    prefix = "New " if new_only else "Discovered "
    if report.subdomains:
        print_subdomains(report.subdomains, title=prefix + "Subdomains")
    if report.subdomains and report.emails:
        console.print()
    if report.emails:
        print_emails(report.emails, title=prefix + "Emails")