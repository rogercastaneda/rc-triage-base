from collections import Counter
from collections.abc import Iterator, Mapping, Sequence

from rc_triage.core.consolidate import merge_findings, priority
from rc_triage.models import (
    Comparison,
    Finding,
    FindingState,
    PreviousDataset,
    RemovedRepository,
    ScanResult,
    ScanStatus,
    TrackedFinding,
)

UNLISTED = "/*"
Identity = tuple[str, str, str, str]


def identity(finding: Finding) -> Identity:
    """The installed version is left out: a still vulnerable upgrade is the same finding."""
    return (finding.repo.lower(), finding.lockfile, finding.package, finding.vulnerability_id)


def compare(results: Sequence[ScanResult], previous: PreviousDataset | None) -> Comparison:
    current = merge_findings(results)
    if previous is None:
        tracked = tuple(TrackedFinding(f, FindingState.EXISTING) for f in current)
        return Comparison(tuple(results), tracked)
    results = (*results, *_unlisted(results, previous))
    by_repo = {r.repo.lower(): r for r in results}
    before = {identity(f) for f in previous.findings}
    now = {identity(f) for f in current}
    absent = tuple(
        f for f in previous.findings if identity(f) not in now and f.repo.lower() in by_repo
    )
    resolved = tuple(f for f in absent if _verifies(by_repo[f.repo.lower()], f))
    tracked = (
        *(
            TrackedFinding(
                f, FindingState.EXISTING if identity(f) in before else FindingState.NEW
            )
            for f in current
        ),
        *(
            TrackedFinding(f, FindingState.NOT_UPDATED)
            for f in absent
            if not _verifies(by_repo[f.repo.lower()], f)
        ),
    )
    return Comparison(
        results=results,
        findings=tuple(sorted(tracked, key=lambda t: priority(t.finding))),
        resolved=tuple(sorted(resolved, key=priority)),
        removed=_removed(by_repo, previous),
        previous_generated_at=previous.generated_at,
    )


def _verifies(result: ScanResult, finding: Finding) -> bool:
    """Whether this scan can tell that the finding is gone.

    The branch compared is the one the finding was seen on, not the one of the previous run:
    otherwise a second run on another branch would resolve what nobody looked at again.
    """
    return result.status is ScanStatus.OK and result.branch == finding.branch


def _known_repositories(previous: PreviousDataset) -> dict[str, str]:
    names = (*(f.repo for f in previous.findings), *previous.repositories)
    return {name.lower(): name for name in names if not name.endswith(UNLISTED)}


def _unlisted(results: Sequence[ScanResult], previous: PreviousDataset) -> Iterator[ScanResult]:
    """Known repositories of an owner that could not be listed: they failed too."""
    failures = {
        r.repo.removesuffix(UNLISTED).lower(): r
        for r in results
        if r.repo.endswith(UNLISTED) and r.status is ScanStatus.FAILED
    }
    present = {r.repo.lower() for r in results}
    for key, name in sorted(_known_repositories(previous).items()):
        failure = failures.get(key.partition("/")[0])
        if failure and key not in present:
            yield ScanResult(
                repo=name,
                status=ScanStatus.FAILED,
                scanned_at=failure.scanned_at,
                error=f"no se pudo listar los repositorios del dueño: {failure.error}",
            )


def _removed(
    by_repo: Mapping[str, ScanResult], previous: PreviousDataset
) -> tuple[RemovedRepository, ...]:
    findings = Counter(f.repo.lower() for f in previous.findings)
    return tuple(
        RemovedRepository(name, findings[key])
        for key, name in sorted(_known_repositories(previous).items())
        if key not in by_repo
    )
