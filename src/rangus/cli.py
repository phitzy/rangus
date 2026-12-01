"""CLI entrypoint for rangus."""

from typing import Optional
import typer
from rich.console import Console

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
    console.print(f"[bold]Email recon for[/bold] {domain} (stub – not yet implemented)")
    # TODO: call modules.emails.run(...)


@app.command()
def subdomains(
    domain: str = typer.Argument(..., help="Target domain"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Passive subdomain discovery (Certificate Transparency, etc.)."""
    console.print(f"[bold]Subdomain recon for[/bold] {domain} (stub – not yet implemented)")
    # TODO: call modules.subdomains.run(...)


@app.command()
def recon(
    domain: str = typer.Argument(..., help="Target domain"),
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write results to file"),
) -> None:
    """Run full passive recon (emails + subdomains + enrichment)."""
    console.print(f"[bold]Full passive recon for[/bold] {domain} (stub – not yet implemented)")
    # TODO: orchestrate modules


if __name__ == "__main__":
    app()
