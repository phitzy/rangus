"""CLI entrypoint for rangus."""

from __future__ import annotations

import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape

from rangus import __version__
from rangus import monitor as monitor_mod
from rangus.core.models import ReconReport
from rangus.modules import emails as emails_mod
from rangus.modules import recon as recon_mod
from rangus.modules import subdomains as subdomains_mod
from rangus.utils.diff import BaselineError, diff_reports, load_baseline
from rangus.utils.domain import normalize_domain
from rangus.utils.dorks import google_search_url
from rangus.utils.output import (
    OutputFormat,
    print_report_tables,
    render,
    write_report,
)
from rangus.utils.output import console as out

app = typer.Typer(
    name="rangus",
    help="Passive recon tool - email discovery + supporting OSINT (DNSDumpster-adjacent).",
    add_completion=False,
    no_args_is_help=True,
    # Subcommands inherit this, so `rangus s -h` works too.
    context_settings={"help_option_names": ["-h", "--help"]},
)

# Status, progress and errors go to stderr; results go to stdout.
# That way `rangus subdomains x.com -f plain | other-tool` only pipes results.
err = Console(stderr=True)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"rangus {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version, is_eager=True, help="Show the version."
    ),
) -> None:
    """Passive recon tool - email discovery + supporting OSINT."""


# --- Shared options ----------------------------------------------------------------

FormatOpt = typer.Option(
    OutputFormat.table,
    "--format",
    "-f",
    case_sensitive=False,
    help="Output format: table (terminal), json, csv, or plain (one result per line).",
)
JsonOpt = typer.Option(False, "--json", "-j", help="Shortcut for --format json.")
OutputOpt = typer.Option(
    None,
    "--output",
    "-o",
    help="Write the full results to this file (in --format; table is saved as JSON).",
)
DiffOpt = typer.Option(
    None,
    "--diff",
    "-d",
    help=(
        "Compare against an earlier JSON report and show only new results. "
        "A missing file counts as a first run."
    ),
)
QuietOpt = typer.Option(False, "--quiet", "-q", help="Less progress output")
LimitOpt = typer.Option(40, "--limit", "-l", min=1, help="Max emails to return")


def _max_dorks_opt(default: int) -> Any:
    return typer.Option(default, "--max-dorks", "-n", min=1, help="How many email dorks to run")


def _fail(label: str, exc: object, code: int = 1) -> typer.Exit:
    """Print an error (escaped, so brackets in it aren't read as markup)."""
    err.print(f"[bold red]{label}:[/bold red] {escape(str(exc))}")
    return typer.Exit(code=code)


def _prepare(
    domain: str, fmt: OutputFormat, json_out: bool, diff_path: Path | None
) -> tuple[str, OutputFormat, ReconReport | None]:
    """
    Shared command setup: normalize the domain, resolve --json, and load the
    --diff baseline before any work (and before -o can overwrite it).
    """
    try:
        domain = normalize_domain(domain)
    except ValueError as exc:
        raise _fail("Error", exc) from None
    fmt = OutputFormat.json if json_out else fmt
    if diff_path is None:
        return domain, fmt, None
    try:
        return domain, fmt, load_baseline(diff_path, domain)
    except BaselineError as exc:
        raise _fail("Bad --diff file", exc) from None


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
                err.print(f"  [dim]- gone: {escape(name)}[/dim]")
            for email in diff.removed_emails:
                err.print(f"  [dim]- gone: {escape(email)}[/dim]")
            if diff.removed_count:
                err.print(
                    "  [dim](gone can also mean a source was down or rate-limited this run)[/dim]"
                )

    write_failed = False
    if output is not None:
        # The --diff baseline must stay JSON, whatever --format is shown on stdout.
        same_as_baseline = diff_path is not None and output.resolve() == diff_path.resolve()
        try:
            write_report(report, output, OutputFormat.json if same_as_baseline else fmt)
        except OSError as exc:
            # Don't lose a finished scan: report the error, then show the results below.
            err.print(
                f"[bold red]Could not write {escape(str(output))}:[/bold red] {escape(str(exc))}"
            )
            write_failed = True
        else:
            total = len(report.subdomains) + len(report.emails)
            err.print(f"[green]Wrote {total} results to {escape(str(output))}[/green]")
            if diff_path is None:
                return

    if fmt is not OutputFormat.table:
        typer.echo(render(shown, fmt), nl=False)
    elif shown.subdomains or shown.emails:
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

    if write_failed:
        raise typer.Exit(code=1)


def _print_google_dorks(domain: str) -> None:
    """Dorks + ready-to-click Google links on stdout, workflow hint on stderr."""
    err.print(f"[bold]Google dorks for {domain}[/bold] (open each link in your browser):\n")
    for i, dork in enumerate(emails_mod.list_dorks(domain, google=True), 1):
        typer.echo(f"  {i:>2}. {dork}\n      {google_search_url(dork)}")
    err.print(
        "\n[dim]Save each results page (Ctrl+S) into one folder, then extract the emails:[/dim]\n"
        f"  rangus emails {domain} --import <folder>"
    )


# --- Commands ------------------------------------------------------------------------


@app.command()
def emails(
    domain: str = typer.Argument(..., help="Target domain (e.g. example.com)"),
    limit: int = LimitOpt,
    max_dorks: int = _max_dorks_opt(5),
    fmt: OutputFormat = FormatOpt,
    json_out: bool = JsonOpt,
    output: Path | None = OutputOpt,
    diff_path: Path | None = DiffOpt,
    show_dorks: bool = typer.Option(
        False,
        "--show-dorks",
        "-s",
        help="Print Google dork links to run in your browser (no searching)",
    ),
    import_paths: list[Path] | None = typer.Option(
        None,
        "--import",
        "-i",
        help=(
            "Extract emails from search-result pages saved in your browser "
            "(files or folders; .html/.mhtml). Repeatable. Skips the automatic sources."
        ),
    ),
    sources: str = typer.Option(
        ",".join(emails_mod.SOURCES),
        "--sources",
        help=f"Comma-separated automatic sources to use ({', '.join(emails_mod.SOURCES)})",
    ),
    debug_dir: Path | None = typer.Option(
        None, "--debug", help="Save each raw DuckDuckGo results page to this directory"
    ),
    quiet: bool = QuietOpt,
) -> None:
    """Discover emails from CT logs, archived pages, search dorks or saved Google results. (alias: e, em)"""
    domain, fmt, baseline = _prepare(domain, fmt, json_out, None if show_dorks else diff_path)

    if show_dorks:
        _print_google_dorks(domain)
        return

    if import_paths:
        err.print(f"[bold cyan]→[/bold cyan] Extracting emails for [bold]{domain}[/bold] "
                  "from saved pages")
        try:
            results = emails_mod.from_saved_pages(
                domain, import_paths, limit=limit, verbose=not quiet
            )
        except (OSError, ValueError) as exc:
            raise _fail("Error", exc) from None
    else:
        chosen = [s.strip().lower() for s in sources.split(",") if s.strip()]
        unknown = sorted(set(chosen) - set(emails_mod.SOURCES))
        if unknown or not chosen:
            raise _fail(
                "Bad --sources",
                f"{', '.join(unknown) or 'none given'} (choose from {', '.join(emails_mod.SOURCES)})",
            )

        err.print(f"[bold cyan]→[/bold cyan] Passive email discovery for [bold]{domain}[/bold]")
        if not quiet:
            err.print(f"[dim]Sources: {', '.join(chosen)}[/dim]\n")

        try:
            results = emails_mod.run(
                domain,
                limit=limit,
                max_dorks=max_dorks,
                verbose=not quiet,
                debug_dir=debug_dir,
                sources=chosen,
            )
        except emails_mod.SearchBlockedError as exc:
            err.print(f"[bold red]Blocked:[/bold red] {escape(str(exc))}")
            err.print(
                "No other source found anything either. Google-dork it by hand instead:  "
                f"rangus emails {domain} --show-dorks"
            )
            raise typer.Exit(code=2) from None
        except Exception as exc:
            raise _fail("Error", exc) from None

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
    """Passive subdomain discovery from keyless sources (CT logs, DNS data, scans). (alias: s, sub)"""
    domain, fmt, baseline = _prepare(domain, fmt, json_out, diff_path)

    err.print(f"[bold cyan]→[/bold cyan] Passive subdomain discovery for [bold]{domain}[/bold]")
    if not quiet:
        err.print(f"[dim]Sources: {' + '.join(subdomains_mod.SOURCE_LABELS)}[/dim]\n")

    try:
        results = subdomains_mod.run(domain, verbose=not quiet)
    except Exception as exc:
        raise _fail("Error", exc) from None

    _emit(
        ReconReport(target=domain, subdomains=results),
        fmt,
        output,
        diff_path,
        baseline,
        sections=["subdomains"],
        empty_hint="The sources answered but listed no subdomains for this domain.",
    )


@app.command()
def recon(
    domain: str = typer.Argument(..., help="Target domain"),
    limit: int = LimitOpt,
    max_dorks: int = _max_dorks_opt(4),
    fmt: OutputFormat = FormatOpt,
    json_out: bool = JsonOpt,
    output: Path | None = OutputOpt,
    diff_path: Path | None = DiffOpt,
    quiet: bool = QuietOpt,
) -> None:
    """Run full passive recon (emails + subdomains). (alias: r)"""
    domain, fmt, baseline = _prepare(domain, fmt, json_out, diff_path)

    err.print(f"[bold]Full passive recon for[/bold] {domain}\n")
    report, sections = recon_mod.run(
        domain, limit=limit, max_dorks=max_dorks, baseline=baseline, verbose=not quiet
    )
    _emit(report, fmt, output, diff_path, baseline, sections=sections)


# --- Monitor ---------------------------------------------------------------------------


def _show_monitor_results(results: list[monitor_mod.TargetResult], fmt: OutputFormat) -> None:
    """Print each target's new results to stdout in the chosen format."""
    reports = monitor_mod.new_only(results)
    if fmt is OutputFormat.json:
        typer.echo("[" + ",\n".join(r.model_dump_json(indent=2) for r in reports) + "]")
    elif fmt is OutputFormat.csv:
        for i, r in enumerate(reports):
            text = render(r, fmt)
            typer.echo(text if i == 0 else text.split("\n", 1)[1], nl=False)
    elif fmt is OutputFormat.plain:
        for r in reports:
            typer.echo(render(r, fmt), nl=False)
    else:
        for r in reports:
            out.print(f"\n[bold]{escape(r.target)}[/bold]")
            print_report_tables(r, new_only=True)

    total = sum(r.new_count for r in results)
    failed = [r.target.domain for r in results if r.error]
    summary = f"{total} new across {len(results)} target(s)"
    if failed:
        summary += f"; problems with: {', '.join(failed)}"
    err.print(f"\n[bold]{escape(summary)}[/bold]")


def _load_monitor_config(config: Path) -> monitor_mod.MonitorConfig:
    try:
        return monitor_mod.load_config(config)
    except monitor_mod.ConfigError as exc:
        raise _fail("Bad config", exc) from None


@app.command()
def monitor(
    config: Path = typer.Argument(
        Path("rangus.toml"),
        help="TOML file listing targets (create one with --init)",
        show_default=True,
    ),
    init: bool = typer.Option(False, "--init", help="Write a starter config to CONFIG and exit"),
    every: str | None = typer.Option(
        None,
        "--every",
        "-e",
        help="Keep running in the foreground, repeating every interval (e.g. 30m, 6h, 1d)",
    ),
    fmt: OutputFormat = FormatOpt,
    json_out: bool = JsonOpt,
    exit_code: bool = typer.Option(
        False, "--exit-code", help="Exit with code 3 if anything new was found (single run only)"
    ),
    quiet: bool = QuietOpt,
) -> None:
    """
    Run recon for every target in CONFIG and show only what's new. (alias: m)

    Each target keeps its baseline in state_dir, so every run reports only
    results that weren't seen before. Schedule it with cron / Task Scheduler,
    or use --every for a simple foreground loop.
    """
    if init:
        try:
            monitor_mod.write_example_config(config)
        except (monitor_mod.ConfigError, OSError) as exc:
            raise _fail("Error", exc) from None
        err.print(f"[green]Wrote starter config to {escape(str(config))}[/green]")
        err.print(f"Edit it, then run:  rangus monitor {escape(str(config))}")
        return

    fmt = OutputFormat.json if json_out else fmt
    try:
        interval = monitor_mod.parse_interval(every) if every else None
    except ValueError as exc:
        raise _fail("Bad --every", exc) from None

    cfg = _load_monitor_config(config)
    while True:
        results = monitor_mod.run_once(cfg, verbose=not quiet)
        _show_monitor_results(results, fmt)

        if interval is None:
            if all(r.diff is None for r in results):
                raise typer.Exit(code=1)  # nothing could be run at all
            if exit_code and any(r.new_count for r in results):
                raise typer.Exit(code=3)
            return

        err.print(f"[dim]Next run in {every} (Ctrl+C to stop)[/dim]")
        try:
            time.sleep(interval)
        except KeyboardInterrupt:
            raise typer.Exit() from None
        # Pick up config edits between runs; keep the last good config if broken.
        try:
            cfg = monitor_mod.load_config(config)
        except monitor_mod.ConfigError as exc:
            err.print(f"[yellow]Config not reloaded: {escape(str(exc))}[/yellow]")


# --- Short aliases (hidden from --help; listed in each command's help) ----------------

for _name, _fn in (
    ("r", recon),
    ("s", subdomains),
    ("sub", subdomains),
    ("e", emails),
    ("em", emails),
    ("m", monitor),
):
    app.command(_name, hidden=True)(_fn)


if __name__ == "__main__":
    app()
