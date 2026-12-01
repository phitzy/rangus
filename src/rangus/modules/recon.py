"""
Run several modules against one domain and combine them into one report.

Shared by `rangus recon` and `rangus monitor`.
"""

from __future__ import annotations

from collections.abc import Iterable

from rich.console import Console
from rich.markup import escape

from rangus.core.models import ReconReport
from rangus.modules import emails, subdomains

console = Console(stderr=True)

MODULES = ("subdomains", "emails")


def run(
    domain: str,
    modules: Iterable[str] = MODULES,
    *,
    limit: int = 40,
    max_dorks: int | None = None,
    baseline: ReconReport | None = None,
    verbose: bool = True,
) -> tuple[ReconReport, list[str]]:
    """
    Run the requested modules (in the fixed MODULES order) against `domain`.

    A failing module never stops the others; the failure is recorded in the
    report's notes. Returns (report, sections), where `sections` lists the
    modules that actually completed, ready to hand to diff_reports().

    If a module failed and `baseline` is given, that module's results are
    carried over from the baseline, so the next --diff run doesn't report
    them all as new again.
    """
    wanted = [m for m in MODULES if m in set(modules)]
    report = ReconReport(target=domain)
    sections: list[str] = []

    for step, module in enumerate(wanted, 1):
        console.print(f"[bold]{step}/{len(wanted)} {module.capitalize()}[/bold]")
        try:
            if module == "subdomains":
                report.subdomains = subdomains.run(domain, verbose=verbose)
            else:
                report.emails = emails.run(
                    domain, limit=limit, max_dorks=max_dorks, verbose=verbose
                )
            sections.append(module)
        except Exception as exc:
            kind = "blocked" if isinstance(exc, emails.SearchBlockedError) else "failed"
            console.print(f"[red]{module.capitalize()} {kind}: {escape(str(exc))}[/red]")
            report.notes.append(f"{module} {kind}: {exc}")

    if baseline is not None:
        for module in wanted:
            if module not in sections and getattr(baseline, module):
                setattr(report, module, getattr(baseline, module))
                report.notes.append(f"{module} carried over from baseline")

    return report, sections
