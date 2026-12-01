"""CLI entrypoint for rangus."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import typer
from rich.console import Console

from rangus.core.models import ReconReport
from rangus.modules import emails as emails_mod
from rangus.modules import subdomains as subdomains_mod
from rangus.utils.diff import BaselineError, diff_reports, load_baseline
from rangus.utils.output import (
    OutputFormat,
    print_report_tables,
    render,
    write_report,
)

app = typer.Typer(
    name="rangus",
    help="Passive recon tool – email discovery + supporting OSINT (DNSDumpster-adjacent).",
    add_completion=False,
)

# Status, progress and errors go to stderr; results go to stdout.
# That way `rangus subdomains x.com -f plain | other-tool` only pipes results.
err = Console(stderr=True)


# --- Shared options ----------------------------------------------------------------

FormatOpt = typer.Option(
    OutputFormat.table,
    "--format",
    "-f",
    case_sensitive=False,
    help="Output format: table (terminal), json, csv, or plain (one result per line).",
)
JsonOpt = typer.Option(False, "--json", help="Shortcut for --format json.")
OutputOpt = typer.Option(
    None,
    "--output",
    "-o",
    help="Write the full results to this file (in --format; table is saved as JSON).",
)
DiffOpt = typer.Option(
    None,
    "--diff",
    help=(
        "Compare against an earlier JSON report and show only new results. "
        "A missing file counts as a first run."
    ),
)
QuietOpt = typer.Option(False, "--quiet", "-q", help="Less progress output")


def _resolve_format(fmt: OutputFormat, json_out: bool) -> OutputFormat:
    return OutputFormat.json if json_out else fmt


def _load_baseline(diff_path: Path | None, domain: str) -> ReconReport | None:
    """Load the --diff baseline before any work (and before -o can overwrite it)."""
    if diff_path is None:
        return None
    try:
        return load_baseline(diff_path, domain)
    except BaselineError as exc:
        err.print(f"[bold red]Bad --diff file:[/bold red] {exc}")
        raise typer.Exit(code=1)


def _emit(
    report: ReconReport,
    fmt: OutputFormat,
    output: Path | None,
    diff_path: Path | None,
    baseline: ReconReport | None,
    sections: Sequence[str],
    empty_hint: str = "",
) -> None:
    """
    Show and/or save a finished report.

    - `-o` always saves the *full* current report (as JSON if it is the --diff file).
    - With `--diff`, stdout shows only results that are new since the baseline.
    - Without `--diff`, stdout shows everything, unless `-o` was given.
    """
    shown = report
    if diff_path is not None:
        diff = diff_reports(baseline, report, sections)
        shown = diff.new_only_report(report)
        err.print(f"[bold]Diff:[/bold] {diff.summary()}")
        if diff.has_baseline and fmt is OutputFormat.table:
            for name in diff.removed_subdomains:
                err.print(f"  [dim]- gone: {name}[/dim]")
            for email in diff.removed_emails:
                err.print(f"  [dim]- gone: {email}[/dim]")
            if diff.removed_count:
                err.print(
                    "  [dim](gone can also mean a source was down or rate-limited this run)[/dim]"
                )

    if output is not None:
        # The --diff baseline must stay JSON, whatever --format is shown on stdout.
        same_as_baseline = diff_path is not None and output.resolve() == diff_path.resolve()
        write_report(report, output, OutputFormat.json if same_as_baseline else fmt)
        total = len(report.subdomains) + len(report.emails)
        err.print(f"[green]Wrote {total} results to {output}[/green]")
        if diff_path is None:
            return

    if fmt is not OutputFormat.table:
        typer.echo(render(shown, fmt), nl=False)
        return

    if shown.subdomains or shown.emails:
        print_report_tables(shown, new_only=diff_path is not None)
        err.print(
            f"\n[dim]{len(shown.subdomains)} subdomains, {len(shown.emails)} emails[/dim]"
        )
    elif diff_path is not None:
        err.print("[green]Nothing new since the baseline.[/green]")
    else:
        err.print("[yellow]No results found.[/yellow]")
        if empty_hint:
            err.print(empty_hint)


# --- Commands ------------------------------------------------------------------------


@app.command()
def emails(
    domain: str = typer.Argument(..., help="Target domain (e.g. example.com)"),
    limit: int = typer.Option(40, "--limit", "-l", help="Max emails to return"),
    max_dorks: int = typer.Option(5, "--max-dorks", help="How many dorks to run"),
    fmt: OutputFormat = FormatOpt,
    json_out: bool = JsonOpt,
    output: Path | None = OutputOpt,
    diff_path: Path | None = DiffOpt,
    show_dorks: bool = typer.Option(
        False, "--show-dorks", help="Only print the dorks (no searching)"
    ),
    debug_dir: Path | None = typer.Option(
        None, "--debug", help="Save each raw search results page to this directory"
    ),
    quiet: bool = QuietOpt,
) -> None:
    """Discover emails associated with a domain using passive search dorks."""
    if show_dorks:
        dorks = emails_mod.list_dorks(domain)
        err.print(f"[bold]Dorks for {domain}:[/bold]\n")
        for i, d in enumerate(dorks, 1):
            typer.echo(f"  {i}. {d}")
        err.print(
            "\n[dim]Copy any of these into a browser search "
            "if automated fetching is blocked.[/dim]"
        )
        return

    fmt = _resolve_format(fmt, json_out)
    baseline = _load_baseline(diff_path, domain)

    err.print(f"[bold cyan]→[/bold cyan] Passive email discovery for [bold]{domain}[/bold]")
    if not quiet:
        err.print("[dim]Source: DuckDuckGo HTML + curated dorks[/dim]\n")

    try:
        results = emails_mod.run(
            domain,
            limit=limit,
            max_dorks=max_dorks,
            verbose=not quiet,
            debug_dir=debug_dir,
        )
    except emails_mod.SearchBlockedError as exc:
        err.print(f"[bold red]Blocked:[/bold red] {exc}")
        err.print(
            "Wait a while before retrying, or run the queries by hand:  "
            f"rangus emails {domain} --show-dorks"
        )
        raise typer.Exit(code=2)
    except Exception as exc:
        err.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    _emit(
        ReconReport(target=domain, emails=results),
        fmt,
        output,
        diff_path,
        baseline,
        sections=["emails"],
        empty_hint=f"Try:  rangus emails {domain} --show-dorks",
    )


@app.command()
def subdomains(
    domain: str = typer.Argument(..., help="Target domain"),
    fmt: OutputFormat = FormatOpt,
    json_out: bool = JsonOpt,
    output: Path | None = OutputOpt,
    diff_path: Path | None = DiffOpt,
    quiet: bool = QuietOpt,
) -> None:
    """Passive subdomain discovery (crt.sh + HackerTarget)."""
    fmt = _resolve_format(fmt, json_out)
    baseline = _load_baseline(diff_path, domain)

    err.print(f"[bold cyan]→[/bold cyan] Passive subdomain discovery for [bold]{domain}[/bold]")
    if not quiet:
        err.print("[dim]Sources: crt.sh + HackerTarget[/dim]\n")

    try:
        results = subdomains_mod.run(domain, verbose=not quiet)
    except Exception as exc:
        err.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    _emit(
        ReconReport(target=domain, subdomains=results),
        fmt,
        output,
        diff_path,
        baseline,
        sections=["subdomains"],
        empty_hint="Sources may be rate-limited or temporarily down.",
    )


@app.command()
def recon(
    domain: str = typer.Argument(..., help="Target domain"),
    limit: int = typer.Option(40, "--limit", "-l", help="Max emails to return"),
    max_dorks: int = typer.Option(4, "--max-dorks", help="How many email dorks to run"),
    fmt: OutputFormat = FormatOpt,
    json_out: bool = JsonOpt,
    output: Path | None = OutputOpt,
    diff_path: Path | None = DiffOpt,
    quiet: bool = QuietOpt,
) -> None:
    """Run full passive recon (emails + subdomains)."""
    fmt = _resolve_format(fmt, json_out)
    baseline = _load_baseline(diff_path, domain)
    notes: list[str] = []
    sections: list[str] = []

    err.print(f"[bold]Full passive recon for[/bold] {domain}\n")

    err.print("[bold]1/2 Subdomains[/bold]")
    try:
        subs = subdomains_mod.run(domain, verbose=not quiet)
        sections.append("subdomains")
    except Exception as exc:
        err.print(f"[red]Subdomains failed: {exc}[/red]")
        notes.append(f"subdomains failed: {exc}")
        subs = []

    err.print("[bold]2/2 Emails[/bold]")
    try:
        found = emails_mod.run(domain, limit=limit, max_dorks=max_dorks, verbose=not quiet)
        sections.append("emails")
    except emails_mod.SearchBlockedError as exc:
        err.print(f"[red]Emails blocked: {exc}[/red]")
        notes.append(f"emails blocked: {exc}")
        found = []
    except Exception as exc:
        err.print(f"[red]Emails failed: {exc}[/red]")
        notes.append(f"emails failed: {exc}")
        found = []

    report = ReconReport(target=domain, emails=found, subdomains=subs, notes=notes)

    # If a module failed, keep its results from the baseline in the saved report,
    # so the next --diff run doesn't report all of them as new again.
    if baseline is not None:
        if "subdomains" not in sections and baseline.subdomains:
            report.subdomains = baseline.subdomains
            report.notes.append("subdomains carried over from baseline")
        if "emails" not in sections and baseline.emails:
            report.emails = baseline.emails
            report.notes.append("emails carried over from baseline")

    _emit(report, fmt, output, diff_path, baseline, sections=sections)


if __name__ == "__main__":
    app()