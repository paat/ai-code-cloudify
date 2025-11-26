"""Progress reporting and display utilities."""

import csv
import io
import json
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table

console = Console()


@dataclass
class ScanStats:
    """Real-time statistics during scan."""

    files_total: int = 0
    files_processed: int = 0
    files_skipped: int = 0
    secrets_found: int = 0
    current_file: str = ""
    errors: int = 0
    llm_calls: int = 0


class ProgressReporter:
    """Rich-based progress reporting for long-running operations."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.stats = ScanStats()
        self._progress: Optional[Progress] = None
        self._task_id: Optional[int] = None

    @contextmanager
    def file_scan_progress(self, total_files: int) -> Iterator["ProgressReporter"]:
        """Context manager for file scanning progress."""
        self.stats.files_total = total_files

        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[dim]{task.fields[current_file]}"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
            transient=not self.verbose,
        ) as progress:
            self._progress = progress
            self._task_id = progress.add_task(
                "Scanning files...",
                total=total_files,
                current_file="",
            )
            yield self

    def update_file(self, file_path: str, skipped: bool = False) -> None:
        """Update progress for a file."""
        self.stats.current_file = file_path

        if skipped:
            self.stats.files_skipped += 1
        else:
            self.stats.files_processed += 1

        if self._progress and self._task_id is not None:
            # Truncate long paths
            display_path = file_path
            if len(display_path) > 50:
                display_path = "..." + display_path[-47:]

            self._progress.update(
                self._task_id,
                advance=1,
                current_file=display_path,
            )

    def found_secret(self, env_var: str, file_path: str, line: int) -> None:
        """Report a found secret."""
        self.stats.secrets_found += 1

        if self.verbose:
            console.print(
                f"  [green]+[/green] Found secret: "
                f"[cyan]{env_var}[/cyan] in {file_path}:{line}"
            )

    def llm_call(self) -> None:
        """Track an LLM API call."""
        self.stats.llm_calls += 1

    def report_error(self, message: str, file_path: Optional[str] = None) -> None:
        """Report an error."""
        self.stats.errors += 1

        if file_path:
            console.print(f"[red]Error[/red] in {file_path}: {message}")
        else:
            console.print(f"[red]Error[/red]: {message}")

    def report_warning(self, message: str) -> None:
        """Report a warning."""
        console.print(f"[yellow]Warning[/yellow]: {message}")

    def print_summary(self) -> None:
        """Print final summary table."""
        table = Table(title="Scan Summary", show_header=False)
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")

        table.add_row("Files Scanned", str(self.stats.files_processed))
        table.add_row("Files Skipped", str(self.stats.files_skipped))
        table.add_row("Secrets Found", str(self.stats.secrets_found))
        table.add_row("LLM Calls", str(self.stats.llm_calls))
        table.add_row("Errors", str(self.stats.errors))

        console.print(table)


class ReportGenerator:
    """Generate reports from audit log data."""

    def __init__(self, audit_data: dict[str, Any]):
        self.data = audit_data

    def to_text(self) -> str:
        """Generate plain text report."""
        lines = []
        lines.append("=" * 60)
        lines.append("CLOUDIFY SCAN REPORT")
        lines.append("=" * 60)
        lines.append("")

        # Summary
        summary = self.data.get("summary", {})
        lines.append("SUMMARY")
        lines.append("-" * 40)
        lines.append(f"  Files Scanned:  {summary.get('files_scanned', 0)}")
        lines.append(f"  Files Modified: {summary.get('files_modified', 0)}")
        lines.append(f"  Secrets Found:  {summary.get('secrets_found', 0)}")
        lines.append(f"  Unique Secrets: {summary.get('unique_secrets', 0)}")
        lines.append(f"  Time (sec):     {summary.get('time_sec', 0):.1f}")
        lines.append(f"  LLM Calls:      {summary.get('llm_calls', 0)}")
        lines.append("")

        # Mappings
        mappings = self.data.get("mappings", [])
        if mappings:
            lines.append("SECRETS FOUND")
            lines.append("-" * 40)
            for m in mappings:
                lines.append(f"  {m.get('env_var', 'UNKNOWN')}")
                lines.append(f"    File:       {m.get('file', 'unknown')}")
                lines.append(f"    Line:       {m.get('line', 0)}")
                lines.append(f"    Confidence: {m.get('confidence', 0):.2f}")
                lines.append(f"    Source:     {m.get('detection_source', 'unknown')}")
                lines.append("")

        # Collisions
        collisions = self.data.get("collisions", [])
        if collisions:
            lines.append("NAME COLLISIONS RESOLVED")
            lines.append("-" * 40)
            for c in collisions:
                lines.append(
                    f"  {c.get('original_suggestion')} -> {c.get('resolved_name')}"
                )
                lines.append(f"    Reason: {c.get('reason', 'unknown')}")
                lines.append("")

        # Warnings
        warnings = self.data.get("warnings", [])
        if warnings:
            lines.append("WARNINGS")
            lines.append("-" * 40)
            for w in warnings:
                lines.append(f"  - {w}")
            lines.append("")

        # Errors
        errors = self.data.get("errors", [])
        if errors:
            lines.append("ERRORS")
            lines.append("-" * 40)
            for e in errors:
                lines.append(f"  - {e}")
            lines.append("")

        return "\n".join(lines)

    def to_json(self) -> str:
        """Generate JSON report."""
        return json.dumps(self.data, indent=2)

    def to_csv(self) -> str:
        """Generate CSV report of mappings."""
        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow(
            ["env_var", "file", "line", "confidence", "detection_source", "value_preview"]
        )

        # Data
        for m in self.data.get("mappings", []):
            writer.writerow(
                [
                    m.get("env_var", ""),
                    m.get("file", ""),
                    m.get("line", 0),
                    m.get("confidence", 0),
                    m.get("detection_source", ""),
                    m.get("value_preview", ""),
                ]
            )

        return output.getvalue()

    def to_html(self) -> str:
        """Generate HTML report."""
        summary = self.data.get("summary", {})
        mappings = self.data.get("mappings", [])

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Cloudify Scan Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; }}
        h1 {{ color: #2563eb; }}
        h2 {{ color: #1e40af; border-bottom: 2px solid #dbeafe; padding-bottom: 8px; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
        th, td {{ border: 1px solid #e5e7eb; padding: 12px; text-align: left; }}
        th {{ background-color: #f3f4f6; }}
        .summary {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin: 20px 0; }}
        .stat {{ background: #f0f9ff; padding: 20px; border-radius: 8px; }}
        .stat-value {{ font-size: 2em; font-weight: bold; color: #2563eb; }}
        .stat-label {{ color: #6b7280; }}
        .confidence-high {{ color: #059669; }}
        .confidence-medium {{ color: #d97706; }}
        .confidence-low {{ color: #dc2626; }}
    </style>
</head>
<body>
    <h1>Cloudify Scan Report</h1>
    <p>Generated: {self.data.get('generated_at', 'unknown')}</p>

    <div class="summary">
        <div class="stat">
            <div class="stat-value">{summary.get('files_scanned', 0)}</div>
            <div class="stat-label">Files Scanned</div>
        </div>
        <div class="stat">
            <div class="stat-value">{summary.get('secrets_found', 0)}</div>
            <div class="stat-label">Secrets Found</div>
        </div>
        <div class="stat">
            <div class="stat-value">{summary.get('time_sec', 0):.1f}s</div>
            <div class="stat-label">Processing Time</div>
        </div>
    </div>

    <h2>Secrets Found</h2>
    <table>
        <tr>
            <th>Environment Variable</th>
            <th>File</th>
            <th>Line</th>
            <th>Confidence</th>
            <th>Detection</th>
        </tr>
"""
        for m in mappings:
            conf = m.get("confidence", 0)
            conf_class = (
                "confidence-high"
                if conf >= 0.9
                else "confidence-medium"
                if conf >= 0.7
                else "confidence-low"
            )
            html += f"""        <tr>
            <td><code>{m.get('env_var', '')}</code></td>
            <td>{m.get('file', '')}</td>
            <td>{m.get('line', 0)}</td>
            <td class="{conf_class}">{conf:.0%}</td>
            <td>{m.get('detection_source', '')}</td>
        </tr>
"""

        html += """    </table>
</body>
</html>"""

        return html
