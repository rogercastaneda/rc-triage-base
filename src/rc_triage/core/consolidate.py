from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from datetime import datetime
from typing import Any

from rc_triage.core.serialize import finding_record, to_document, tracked_record
from rc_triage.models import (
    Comparison,
    Finding,
    FindingState,
    Notice,
    ScannerInfo,
    ScanResult,
    ScanStatus,
)


def merge_findings(results: Sequence[ScanResult]) -> tuple[Finding, ...]:
    """Actionable first: production, with a fix, most severe."""
    return tuple(sorted((f for r in results for f in r.findings), key=priority))


def consolidate(
    comparison: Comparison,
    notices: Sequence[Notice],
    *,
    scanner: ScannerInfo,
    generated_at: datetime,
) -> dict[str, Any]:
    ordered = sorted(comparison.results, key=lambda r: r.repo.lower())
    findings = comparison.findings
    statuses = Counter(r.status for r in ordered)
    states = Counter(t.state for t in findings)
    previous = comparison.previous_generated_at
    return {
        "generated_at": generated_at.isoformat(),
        "scanner": asdict(scanner),
        "summary": {
            "repositories": len(ordered),
            "statuses": {status.value: statuses[status] for status in ScanStatus},
            "findings": len(findings),
            "production_findings": sum(not t.finding.dev for t in findings),
        },
        "comparison": {
            "baseline": previous is None,
            "previous_generated_at": previous.isoformat() if previous else None,
            "new": states[FindingState.NEW],
            "not_updated": states[FindingState.NOT_UPDATED],
            "resolved": len(comparison.resolved),
            "removed_repositories": [asdict(r) for r in comparison.removed],
        },
        "repositories": [_repository(r) for r in ordered],
        "findings": [tracked_record(t) for t in findings],
        "resolved": [finding_record(f) for f in comparison.resolved],
        "notices": [asdict(n) for n in notices],
    }


def _repository(result: ScanResult) -> dict[str, Any]:
    document = to_document(result)
    return {k: v for k, v in document.items() if k not in {"findings", "scanner"}}


def priority(finding: Finding) -> tuple[bool, bool, int, str, str, str, str]:
    return (
        finding.dev,
        not finding.has_fix,
        -finding.severity,
        finding.repo.lower(),
        finding.lockfile,
        finding.package,
        finding.vulnerability_id,
    )
