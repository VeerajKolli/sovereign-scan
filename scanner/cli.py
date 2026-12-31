from pathlib import Path
import typer
from rich.console import Console
from rich.table import Table
from scanner.domain import scan_domain
from scanner.repo import scan_directory

app = typer.Typer(help="EU Sovereignty & NIS2 Dependency Scanner")
console = Console()


@app.command()
def domain(target: str):
    """Scan a public domain for US cloud hosting and hidden SaaS subprocessors."""
    console.print(f"\n[bold]Scanning domain:[/bold] {target}...\n")
    report = scan_domain(target)

    table = Table(title=f"Sovereignty Score: {report['score']}/100")
    table.add_column("Layer", style="cyan")
    table.add_column("Target", style="white")
    table.add_column("Assessment", style="bold")

    for item in report["findings"]:
        color = "red" if "HIGH RISK" in item["detail"] else "green"
        table.add_row(item["layer"], item["target"], f"[{color}]{item['detail']}[/{color}]")

    console.print(table)


@app.command()
def repo(path: Path = Path(".")):
    """Scan local Terraform, Kubernetes, and app files for sovereignty risks."""
    console.print(f"\n[bold]Scanning repository:[/bold] {path.resolve()}...\n")
    issues = scan_directory(path)

    if not issues:
        console.print("[green]No sovereignty or lock-in issues found! (Score: 100/100)[/green]")
        return

    penalty = sum(20 if item["severity"] == "HIGH" else 10 for item in issues)
    score = max(0, 100 - penalty)

    table = Table(title=f"Sovereignty Score: {score}/100")
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Location", style="white")
    table.add_column("Assessment", style="bold")
    table.add_column("Dutch / EU Alternative", style="yellow")

    for item in issues:
        color = "red" if item["severity"] == "HIGH" else "yellow"
        assessment = f"[{color}][{item['severity']}] {item['message']}[/{color}]\n[dim]{item['snippet']}[/dim]"
        table.add_row(
            item["rule"],
            item["file"],
            assessment,
            item["alternative"],
        )

    console.print(table)

if __name__ == "__main__":
    app()
