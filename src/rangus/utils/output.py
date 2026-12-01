"""Result formatting: rich terminal tables and JSON/CSV export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

from rich.console import Console
from rich.table import Table

from rangus.core.models import ReconReport, EmailResult, SubdomainResult

console = Console()


def print_emails(emails: Sequence[EmailResult]) -> None:
    table = Table(title="Discovered Emails", show_lines=False)
    table.add_column("Email", style="cyan")
    table.add_column("Source")
    table.add_column("URL", overflow="fold")
    for e in emails:
        table.add_row(e.email, e.source, e.url or "")
    console.print(table)


def print_subdomains(subs: Sequence[SubdomainResult]) -> None:
    table = Table(title="Discovered Subdomains", show_header=True, header_style="bold")
    table.add_column("#", style="dim", width=4)
    table.add_column("Subdomain", style="green")
    table.add_column("Source", style="dim")
    for i, s in enumerate(subs, 1):
        table.add_row(str(i), s.subdomain, s.source)
    console.print(table)


def to_json(report: ReconReport, path: str | Path | None = None) -> str:
    data = report.model_dump(mode="json")
    text = json.dumps(data, indent=2)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text
