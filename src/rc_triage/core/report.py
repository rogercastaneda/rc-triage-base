"""What the reports list. The datasets stay complete: the threshold applies only here."""

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

from rc_triage.core.tally import RepositoryTally, tally_repositories
from rc_triage.models import (
    Comparison,
    Finding,
    FindingState,
    Notice,
    RemovedRepository,
    ScannerInfo,
    ScanStatus,
    Severity,
    TrackedFinding,
)

SEVERITIES = tuple(reversed(Severity))
_MOST_AFFECTED_LIMIT = 10
_STATUS_ORDER = (ScanStatus.FAILED, ScanStatus.NO_COVERAGE, ScanStatus.PARTIAL, ScanStatus.OK)


@dataclass(frozen=True)
class Report:
    generated_at: datetime
    scanner: ScannerInfo
    severity_min: Severity
    previous_generated_at: datetime | None
    repositories: tuple[RepositoryTally, ...]  # Incomplete first, then most affected.
    findings: tuple[TrackedFinding, ...]  # All of them, in actionable order.
    resolved: tuple[Finding, ...]
    removed: tuple[RemovedRepository, ...]
    notices: tuple[Notice, ...]

    @property
    def baseline(self) -> bool:
        return self.previous_generated_at is None

    @property
    def incomplete(self) -> tuple[RepositoryTally, ...]:
        return tuple(t for t in self.repositories if t.result.status is not ScanStatus.OK)

    @property
    def analyzed_something(self) -> bool:
        analyzed = (ScanStatus.OK, ScanStatus.PARTIAL)
        return any(t.result.status in analyzed for t in self.repositories)

    @property
    def most_affected(self) -> tuple[RepositoryTally, ...]:
        affected = sorted((t for t in self.repositories if t.findings), key=_most_affected_first)
        return tuple(affected[:_MOST_AFFECTED_LIMIT])

    def listed(self, *, dev: bool) -> tuple[TrackedFinding, ...]:
        return tuple(
            t for t in self.findings
            if t.finding.dev is dev and is_listed(t.finding.severity, self.severity_min)
        )

    def hidden(self, *, dev: bool) -> int:
        return sum(t.finding.dev is dev for t in self.findings) - len(self.listed(dev=dev))

    def totals(self, *, dev: bool) -> Counter[Severity]:
        return Counter(t.finding.severity for t in self.findings if t.finding.dev is dev)

    @property
    def listed_resolved(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.resolved if is_listed(f.severity, self.severity_min))

    @property
    def hidden_resolved(self) -> int:
        return len(self.resolved) - len(self.listed_resolved)

    def count(self, state: FindingState) -> int:
        return sum(t.state is state for t in self.findings)

    def hidden_in(self, findings: Iterable[TrackedFinding]) -> int:
        return sum(not is_listed(t.finding.severity, self.severity_min) for t in findings)

    @property
    def hidden_new(self) -> int:
        return self.hidden_in(t for t in self.findings if t.state is FindingState.NEW)


def is_listed(severity: Severity, severity_min: Severity) -> bool:
    return severity is Severity.UNKNOWN or severity >= severity_min


def build_report(
    comparison: Comparison,
    notices: Sequence[Notice],
    *,
    scanner: ScannerInfo,
    generated_at: datetime,
    severity_min: Severity,
) -> Report:
    repositories = sorted(
        tally_repositories(comparison),
        key=lambda t: (_STATUS_ORDER.index(t.result.status), _most_affected_first(t)),
    )
    return Report(
        generated_at=generated_at,
        scanner=scanner,
        severity_min=severity_min,
        previous_generated_at=comparison.previous_generated_at,
        repositories=tuple(repositories),
        findings=comparison.findings,
        resolved=comparison.resolved,
        removed=comparison.removed,
        notices=tuple(notices),
    )


def _most_affected_first(tally: RepositoryTally) -> tuple[tuple[int, ...], int, str]:
    production = tally.production
    return (
        tuple(-production[s] for s in SEVERITIES),
        -len(tally.findings),
        tally.result.repo.lower(),
    )
