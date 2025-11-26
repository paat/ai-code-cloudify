"""CLI entry point for cloudify."""

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from cloudify import __version__

app = typer.Typer(
    name="cloudify",
    help="AI-powered code anonymization for cloud readiness",
    add_completion=True,
)
console = Console()


def version_callback(value: bool) -> None:
    """Print version and exit."""
    if value:
        console.print(f"cloudify version {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        None,
        "--version",
        "-V",
        callback=version_callback,
        is_eager=True,
        help="Show version and exit",
    ),
) -> None:
    """AI-powered code anonymization for cloud readiness."""
    pass


@app.command()
def scan(
    target_dir: Path = typer.Argument(
        Path("."),
        help="Directory to scan for secrets",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
    output_dir: Path = typer.Option(
        Path("./cloudify-output"),
        "--output-dir",
        "-o",
        help="Output directory for artifacts",
    ),
    llm_url: str = typer.Option(
        "http://127.0.0.1:8080",
        "--llm-url",
        help="URL of llama.cpp server",
    ),
    context_size: int = typer.Option(
        32768,
        "--context-size",
        "-c",
        help="LLM context window size in tokens",
        min=1024,
        max=131072,
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Enable verbose output",
    ),
    no_grammar: bool = typer.Option(
        False,
        "--no-grammar",
        help="Disable GBNF grammar constraint (use if server doesn't support it)",
    ),
) -> None:
    """
    Analyze repository for secrets without making changes.

    Produces audit_log.json with detected secrets and suggested transformations.
    """
    from cloudify.core.config import CloudifyConfig
    from cloudify.core.orchestrator import Orchestrator

    config = CloudifyConfig.from_args(
        target_dir=target_dir,
        output_dir=output_dir,
        llm_url=llm_url,
        context_size=context_size,
        dry_run=True,
        verbose=verbose,
        use_grammar=not no_grammar,
    )

    orchestrator = Orchestrator(config)

    try:
        orchestrator.run()
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(1)


@app.command()
def apply(
    target_dir: Path = typer.Argument(
        Path("."),
        help="Directory to process",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
    output_dir: Path = typer.Option(
        Path("./cloudify-output"),
        "--output-dir",
        "-o",
        help="Output directory for artifacts",
    ),
    llm_url: str = typer.Option(
        "http://127.0.0.1:8080",
        "--llm-url",
        help="URL of llama.cpp server",
    ),
    context_size: int = typer.Option(
        32768,
        "--context-size",
        "-c",
        help="LLM context window size in tokens",
        min=1024,
        max=131072,
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        "-n",
        help="Analyze without modifying files",
    ),
    backup: bool = typer.Option(
        True,
        "--backup/--no-backup",
        help="Create .bak files before modification",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Skip confirmation prompts",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Enable verbose output",
    ),
    no_grammar: bool = typer.Option(
        False,
        "--no-grammar",
        help="Disable GBNF grammar constraint (use if server doesn't support it)",
    ),
) -> None:
    """
    Transform code to use environment variables.

    Produces .env file with extracted secrets and modifies source files.
    """
    from cloudify.core.config import CloudifyConfig
    from cloudify.core.orchestrator import Orchestrator

    config = CloudifyConfig.from_args(
        target_dir=target_dir,
        output_dir=output_dir,
        llm_url=llm_url,
        context_size=context_size,
        dry_run=dry_run,
        backup=backup,
        verbose=verbose,
        use_grammar=not no_grammar,
    )

    if not force and not dry_run:
        console.print(
            f"[yellow]Warning:[/yellow] This will modify source files in {target_dir}"
        )
        if not typer.confirm("Continue?"):
            raise typer.Abort()

    orchestrator = Orchestrator(config)

    try:
        orchestrator.run()
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(1)


@app.command()
def report(
    audit_file: Path = typer.Argument(
        ...,
        help="Path to audit_log.json",
        exists=True,
        file_okay=True,
        dir_okay=False,
    ),
    format: str = typer.Option(
        "text",
        "--format",
        "-f",
        help="Output format: text, json, csv, html",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file (defaults to stdout)",
    ),
) -> None:
    """
    Generate human-readable report from audit log.
    """
    import json

    from cloudify.cli.progress import ReportGenerator

    try:
        with open(audit_file) as f:
            audit_data = json.load(f)

        generator = ReportGenerator(audit_data)

        if format == "text":
            content = generator.to_text()
        elif format == "json":
            content = generator.to_json()
        elif format == "csv":
            content = generator.to_csv()
        elif format == "html":
            content = generator.to_html()
        else:
            console.print(f"[red]Unknown format:[/red] {format}")
            raise typer.Exit(1)

        if output:
            output.write_text(content)
            console.print(f"[green]Report written to:[/green] {output}")
        else:
            console.print(content)

    except FileNotFoundError:
        console.print(f"[red]File not found:[/red] {audit_file}")
        raise typer.Exit(1)
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON:[/red] {e}")
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
