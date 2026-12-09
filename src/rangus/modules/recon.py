"""
Run several modules against one domain and combine them into one report.

Shared by full recon (`rangus example.com`) and `rangus monitor`.
"""

from __future__ import annotations

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

from rich.console import Console
from rich.markup import escape

from rangus.core.models import EmailResult, ReconReport, SubdomainResult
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
    Run the requested modules concurrently against `domain`; results and
    notes are recorded in the fixed MODULES order.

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

    def run_module(module: str) -> list[SubdomainResult] | list[EmailResult]:
        if module == "subdomains":
            return subdomains.run(domain, verbose=verbose)
        return emails.run(domain, limit=limit, max_dorks=max_dorks, verbose=verbose)

    # The modules query different hosts and spend most of their time waiting,
    # so run them together. crt.sh, which both use, is still downloaded once
    # (see subdomains.crtsh_identities). Results are recorded in MODULES order.
    console.print(f"[bold]Running {', '.join(wanted)}[/bold]")
    with ThreadPoolExecutor(max_workers=max(1, len(wanted))) as pool:
        futures = {module: pool.submit(run_module, module) for module in wanted}

    for module in wanted:
        try:
            setattr(report, module, futures[module].result())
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
