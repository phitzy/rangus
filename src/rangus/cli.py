"""CLI entrypoint for rangus."""

from pathlib import Path
from typing import Optional
import typer
from rich.console import Console

from rangus.modules import subdomains as subdomains_mod
from rangus.modules import emails as emails_mod
from rangus.utils.output import print_subdomains, print_emails, to_json
from rangus.core.models import ReconReport

app = typer.Typer(
    name="rangus",
    help="Passive recon tool – email discovery + supporting OSINT (DNSDumpster-adjacent).",
    add_completion=False,
)
console = Console()


@app.command()
def emails(
    domain: str = typer.Argument(..., help="Target domain (e.g. example.com)"),
    limit: int = typer.Option(40, "--limit", "-l", help="Max emails to return"),
    max_dorks: int = typer.Option(5, "--max-dorks", help="How many dorks to run"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write JSON to file"),
    show_dorks: bool = typer.Option(False, "--show-dorks", help="Only print the dorks (no searching)"),
    debug_dir: Optional[Path] = typer.Option(
        None, "--debug", help="Save each raw search results page to this directory"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Less progress output"),
) -> None:
    """Discover emails associated with a domain using passive search dorks."""
    if show_dorks:
        dorks = emails_mod.list_dorks(domain)
        console.print(f"[bold]Dorks for {domain}:[/bold]\n")
        for i, d in enumerate(dorks, 1):
            console.print(f"  {i}. {d}")
        console.print("\n[dim]Copy any of these into a browser search if automated fetching is blocked.[/dim]")
        return

    console.print(f"[bold cyan]→[/bold cyan] Passive email discovery for [bold]{domain}[/bold]")
    if not quiet:
        console.print("[dim]Source: DuckDuckGo HTML + curated dorks[/dim]\n")

    try:
        results = emails_mod.run(
            domain,
            limit=limit,
            max_dorks=max_dorks,
            verbose=not quiet,
            debug_dir=debug_dir,
        )
    except emails_mod.SearchBlockedError as exc:
        console.print(f"[bold red]Blocked:[/bold red] {exc}")
        console.print(
            "Wait a while before retrying, or run the queries by hand:  "
            f"rangus emails {domain} --show-dorks"
        )
        raise typer.Exit(code=2)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not results:
        console.print("[yellow]No emails found for this domain with the current dorks.[/yellow]")
        console.print("Try:  rangus emails <domain> --show-dorks")
        return

    if json_out or output:
        report = ReconReport(target=domain, emails=results)
        text = to_json(report, path=output)
        if json_out and not output:
            console.print(text)
        elif output:
            console.print(f"[green]Wrote {len(results)} emails to {output}[/green]")
    else:
        print_emails(results)
        console.print(f"\n[dim]Found {len(results)} unique emails[/dim]")


@app.command()
def subdomains(
    domain: str = typer.Argument(..., help="Target domain"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write JSON results to file"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Less progress output"),
) -> None:
    """Passive subdomain discovery (crt.sh + HackerTarget)."""
    console.print(f"[bold cyan]→[/bold cyan] Passive subdomain discovery for [bold]{domain}[/bold]")
    if not quiet:
        console.print("[dim]Sources: crt.sh + HackerTarget[/dim]\n")

    try:
        results = subdomains_mod.run(domain, verbose=not quiet)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not results:
        console.print("[yellow]No subdomains found (sources may be rate-limited or temporarily down).[/yellow]")
        return

    if json_out or output:
        report = ReconReport(target=domain, subdomains=results)
        text = to_json(report, path=output)
        if json_out and not output:
            console.print(text)
        elif output:
            console.print(f"[green]Wrote {len(results)} subdomains to {output}[/green]")
    else:
        print_subdomains(results)
        console.print(f"\n[dim]Found {len(results)} unique subdomains[/dim]")


@app.command()
def recon(
    domain: str = typer.Argument(..., help="Target domain"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write results to file"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Less progress output"),
) -> None:
    """Run full passive recon (emails + subdomains)."""
    console.print(f"[bold]Full passive recon for[/bold] {domain}\n")

    console.print("[bold]1/2 Subdomains[/bold]")
    try:
        subs = subdomains_mod.run(domain, verbose=not quiet)
    except Exception as exc:
        console.print(f"[red]Subdomains failed: {exc}[/red]")
        subs = []

    console.print("[bold]2/2 Emails[/bold]")
    try:
        emails = emails_mod.run(domain, limit=40, max_dorks=4, verbose=not quiet)
    except Exception as exc:
        console.print(f"[red]Emails failed: {exc}[/red]")
        emails = []

    report = ReconReport(target=domain, emails=emails, subdomains=subs)

    if json_out or output:
        text = to_json(report, path=output)
        if json_out and not output:
            console.print(text)
        elif output:
            console.print(f"[green]Full report written to {output}[/green]")
    else:
        if subs:
            print_subdomains(subs)
            console.print()
        if emails:
            print_emails(emails)
        if not subs and not emails:
            console.print("[yellow]No results from either module.[/yellow]")
        else:
            console.print(f"\n[dim]Total: {len(subs)} subdomains, {len(emails)} emails[/dim]")


if __name__ == "__main__":
    app()