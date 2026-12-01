from dataclasses import asdict
from typing import Any

from rc_triage.models import Finding, ScanResult, TrackedFinding


def finding_record(finding: Finding) -> dict[str, Any]:
    return asdict(finding) | {
        "severity": finding.severity.name,
        "scanned_at": finding.scanned_at.isoformat(),
    }


def tracked_record(tracked: TrackedFinding) -> dict[str, Any]:
    return finding_record(tracked.finding) | {"state": tracked.state.value}


def to_document(result: ScanResult) -> dict[str, Any]:
    return asdict(result) | {
        "scanned_at": result.scanned_at.isoformat(),
        "findings": [finding_record(f) for f in result.findings],
    }
