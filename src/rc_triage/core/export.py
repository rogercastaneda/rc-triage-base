from collections.abc import Sequence
from dataclasses import fields

from rc_triage.core.serialize import tracked_record
from rc_triage.core.tally import RepositoryTally
from rc_triage.models import Finding, FindingState, ScanStatus, TrackedFinding

CSV_COLUMNS = (*(field.name for field in fields(Finding)), "state")
REPOSITORY_COLUMNS = (
    "repo", "status", "branch", "commit", "scanned_at", "findings", "production_findings",
    "new_findings", "not_updated_findings", "uncovered_manifests", "error",
)


def to_csv_rows(findings: Sequence[TrackedFinding]) -> list[dict[str, str]]:
    return [_cells(tracked_record(t)) for t in findings]


def to_repository_rows(tallies: Sequence[RepositoryTally]) -> list[dict[str, str]]:
    return [_cells(_repository_record(t)) for t in tallies]


def _repository_record(tally: RepositoryTally) -> dict[str, object]:
    result = tally.result
    detected = tally.detected

    def count(amount: int) -> int | str:
        # Empty instead of zero unless the scan was complete: a zero reads as clean.
        return amount if amount or result.status is ScanStatus.OK else ""

    return {
        "repo": result.repo,
        "status": result.status.value,
        "branch": result.branch,
        "commit": result.commit,
        "scanned_at": result.scanned_at.isoformat(),
        "findings": count(len(detected)),
        "production_findings": count(sum(not t.finding.dev for t in detected)),
        "new_findings": count(sum(t.state is FindingState.NEW for t in detected)),
        "not_updated_findings": tally.not_updated,
        "uncovered_manifests": "; ".join(result.uncovered_manifests),
        "error": result.error,
    }


def _cells(record: dict[str, object]) -> dict[str, str]:
    return {column: _cell(value) for column, value in record.items()}


def _cell(value: object) -> str:
    if isinstance(value, tuple):
        return _cell(" ".join(value))
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    # Spreadsheets run cells that look like formulas, and these values come from third parties.
    is_formula = text.startswith(("=", "+", "-", "\t", "\r")) or (
        text.startswith("@") and "(" in text
    )
    return f"'{text}" if is_formula else text
