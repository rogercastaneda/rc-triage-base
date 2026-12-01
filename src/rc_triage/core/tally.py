from collections import Counter
from dataclasses import dataclass

from rc_triage.models import (
    Comparison,
    FindingState,
    ScanResult,
    ScanStatus,
    Severity,
    TrackedFinding,
)


@dataclass(frozen=True)
class RepositoryTally:
    result: ScanResult
    findings: tuple[TrackedFinding, ...]  # Seen in this run plus carried from earlier ones.

    @property
    def detected(self) -> tuple[TrackedFinding, ...]:
        return tuple(t for t in self.findings if t.state is not FindingState.NOT_UPDATED)

    @property
    def production(self) -> Counter[Severity]:
        return Counter(t.finding.severity for t in self.findings if not t.finding.dev)

    @property
    def development(self) -> int:
        return sum(t.finding.dev for t in self.findings)

    @property
    def new(self) -> int:
        return sum(t.state is FindingState.NEW for t in self.findings)

    @property
    def not_updated(self) -> int:
        return len(self.findings) - len(self.detected)

    @property
    def other_branches(self) -> tuple[str, ...]:
        """Branches of carried findings that this run did not scan."""
        if self.result.status in (ScanStatus.FAILED, ScanStatus.NO_COVERAGE):
            return ()
        carried = (t.finding.branch for t in self.findings if t.state is FindingState.NOT_UPDATED)
        return tuple(sorted({b for b in carried if b != self.result.branch}))


def tally_repositories(comparison: Comparison) -> tuple[RepositoryTally, ...]:
    """One tally per repository of the run, with or without findings, ordered by name."""
    findings: dict[str, list[TrackedFinding]] = {}
    for tracked in comparison.findings:
        findings.setdefault(tracked.finding.repo.lower(), []).append(tracked)
    return tuple(
        RepositoryTally(r, tuple(findings.get(r.repo.lower(), ())))
        for r in sorted(comparison.results, key=lambda r: r.repo.lower())
    )
