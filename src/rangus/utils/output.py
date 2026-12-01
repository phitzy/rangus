"""Result formatting: rich terminal tables and JSON/CSV export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from rangus.core.models import ReconReport, EmailResult, SubdomainResult

console = Console()


def print_emails(emails: list[EmailResult]) -> None:
    table = Table(title="Discovered Emails")
    table.add_column("Email", style="cyan")
    table.add_column("Source")
    table.add_column("URL", overflow="fold")
    for e in emails:
        table.add_row(e.email, e.source, e.url or "")
    console.print(table)


def print_subdomains(subs: list[SubdomainResult]) -> None:
    table = Table(title="Discovered Subdomains")
    table.add_column("Subdomain", style="green")
    table.add_column("Source")
    for s in subs:
        table.add_row(s.subdomain, s.source)
    console.print(table)


def to_json(report: ReconReport, path: str | Path | None = None) -> str:
    data = report.model_dump(mode="json")
    text = json.dumps(data, indent=2)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text
