"""
Reporting layer: renders AnalysisResult objects as a terminal table,
or exports them as JSON / CSV for inclusion in a pentest report.
"""

import csv
import json
import sys
from typing import List

from .analyzer import AnalysisResult

try:
    from rich.console import Console
    from rich.table import Table
    _HAS_RICH = True
except ImportError:
    _HAS_RICH = False


VERDICT_STYLE = {
    "likely_valid_username": "bold red",
    "likely_invalid": "green",
    "inconclusive": "yellow",
}


def print_table(results: List[AnalysisResult]) -> None:
    if _HAS_RICH:
        console = Console()
        table = Table(title="Timing-Based Username Enumeration Analysis")
        table.add_column("Username")
        table.add_column("Samples", justify="right")
        table.add_column("Mean (ms)", justify="right")
        table.add_column("Δ vs baseline (ms)", justify="right")
        table.add_column("Z-score", justify="right")
        table.add_column("p-value", justify="right")
        table.add_column("Cohen's d", justify="right")
        table.add_column("Errors", justify="right")
        table.add_column("Verdict")

        for r in results:
            style = VERDICT_STYLE.get(r.verdict, "")
            table.add_row(
                r.username,
                str(r.n_samples),
                f"{r.mean_ms:.2f}",
                f"{r.delta_ms:+.2f}",
                f"{r.z_score:.2f}",
                f"{r.p_value:.4f}",
                f"{r.cohens_d:.2f}",
                str(r.error_count),
                f"[{style}]{r.verdict}[/{style}]",
            )
        console.print(table)
    else:
        # Fallback plain-text table if 'rich' isn't installed
        header = f"{'Username':<20}{'Samples':>8}{'Mean(ms)':>10}{'Δ(ms)':>10}{'Z':>8}{'p':>10}{'d':>8}{'Err':>5}  Verdict"
        print(header)
        print("-" * len(header))
        for r in results:
            print(
                f"{r.username:<20}{r.n_samples:>8}{r.mean_ms:>10.2f}"
                f"{r.delta_ms:>+10.2f}{r.z_score:>8.2f}{r.p_value:>10.4f}"
                f"{r.cohens_d:>8.2f}{r.error_count:>5}  {r.verdict}"
            )


def to_json(results: List[AnalysisResult]) -> str:
    return json.dumps([r.__dict__ for r in results], indent=2, ensure_ascii=False)


def to_csv(results: List[AnalysisResult]) -> str:
    output = sys.stdout
    fieldnames = list(results[0].__dict__.keys()) if results else []
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for r in results:
        writer.writerow(r.__dict__)
    return ""


def write_results(results: List[AnalysisResult], fmt: str, output_file: str = None) -> None:
    if fmt == "table":
        print_table(results)
        return

    if fmt == "json":
        content = to_json(results)
    elif fmt == "csv":
        import io
        buf = io.StringIO()
        fieldnames = list(results[0].__dict__.keys()) if results else []
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow(r.__dict__)
        content = buf.getvalue()
    else:
        raise ValueError(f"Unknown output format: {fmt}")

    if output_file:
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[+] Results written to {output_file}")
    else:
        print(content)
