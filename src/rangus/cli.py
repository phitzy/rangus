"""CLI entrypoint for rangus."""

from typing import Optional
import typer
from rich.console import Console

from rangus.modules import subdomains as subdomains_mod
from rangus.utils.output import print_subdomains, to_json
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
    limit: int = typer.Option(50, "--limit", "-l", help="Max results to return"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Discover emails associated with a domain using passive Google dorking."""
    console.print(f"[bold]Email recon for[/bold] {domain} (not yet implemented)")
    # Next module we will build


@app.command()
def subdomains(
    domain: str = typer.Argument(..., help="Target domain"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write JSON results to file"),
) -> None:
    """Passive subdomain discovery (Certificate Transparency via crt.sh)."""
    console.print(f"[bold cyan]→[/bold cyan] Passive subdomain discovery for [bold]{domain}[/bold]")
    console.print("[dim]Sources: crt.sh + HackerTarget (free, no API key)[/dim]")

    try:
        results = subdomains_mod.run(domain)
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
        console.print(f"\n[dim]Found {len(results)} unique subdomains (source: crt.sh)[/dim]")


@app.command()
def recon(
    domain: str = typer.Argument(..., help="Target domain"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write results to file"),
) -> None:
    """Run full passive recon (emails + subdomains + enrichment)."""
    console.print(f"[bold]Full passive recon for[/bold] {domain} (emails module still pending)")
    # For now just call subdomains as a preview
    subdomains(domain=domain, json_out=json_out, output=output)


if __name__ == "__main__":
    app()
