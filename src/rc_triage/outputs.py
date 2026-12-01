from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from rc_triage.adapters.store import write_csv, write_json, write_text
from rc_triage.core.consolidate import consolidate
from rc_triage.core.export import (
    CSV_COLUMNS,
    REPOSITORY_COLUMNS,
    to_csv_rows,
    to_repository_rows,
)
from rc_triage.core.report import build_report
from rc_triage.core.report_html import to_html
from rc_triage.core.report_markdown import to_markdown
from rc_triage.core.tally import tally_repositories
from rc_triage.models import Comparison, Notice, ScannerInfo, Severity

DATASET = "findings.json"
OUTPUT_FILES = (DATASET, "findings.csv", "repositories.csv", "report.md", "report.html")


def write_outputs(
    comparison: Comparison,
    notices: Sequence[Notice],
    *,
    scanner: ScannerInfo,
    generated_at: datetime,
    severity_min: Severity,
    directory: Path,
) -> tuple[Path, ...]:
    report = build_report(
        comparison,
        notices,
        scanner=scanner,
        generated_at=generated_at,
        severity_min=severity_min,
    )
    markdown, page = to_markdown(report), to_html(report)
    document = consolidate(comparison, notices, scanner=scanner, generated_at=generated_at)
    paths = tuple(directory / name for name in OUTPUT_FILES)
    dataset, findings, repositories, markdown_path, html_path = paths
    write_csv(to_csv_rows(comparison.findings), CSV_COLUMNS, findings)
    write_csv(
        to_repository_rows(tally_repositories(comparison)), REPOSITORY_COLUMNS, repositories
    )
    write_text(markdown, markdown_path)
    write_text(page, html_path)
    # Last on purpose: it is what the next run compares against, so it must not get ahead of a
    # run that failed to write the rest.
    write_json(document, dataset)
    return paths
