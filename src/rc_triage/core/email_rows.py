"""The repository rows of the email: one per repository of the run, those with news first.

The texts of the cells are plain text: each renderer escapes them.
"""

from collections import Counter
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from rc_triage.core.actionable import Groups, actionable
from rc_triage.core.alerts import AlertPlan
from rc_triage.core.compare import UNLISTED, Identity
from rc_triage.core.escaping import single_line
from rc_triage.core.links import issue_url
from rc_triage.core.snapshot import RepositoryState, Snapshot
from rc_triage.models import FindingState, ScanStatus, Severity

_PACKAGES_NAMED = 3
# What a pending repository still has to say about its analysis.
_ANALYSIS_NOTE = {
    ScanStatus.PARTIAL: "análisis parcial",
    ScanStatus.NO_COVERAGE: "sin analizar",
    ScanStatus.FAILED: "sin analizar",
}


@dataclass(frozen=True)
class Changes:
    """New or resolved findings of one repository."""

    count: int
    packages: tuple[str, ...]  # Each one once, in the order in which they are named.


@dataclass(frozen=True)
class RepositoryRow:
    """`status_text` and `pending_text` assume pending findings: the table lists no other row."""

    repo: str  # owner/name, or owner/* when the owner could not be listed.
    status: ScanStatus
    severities: Mapping[Severity, int]  # Pending findings by their highest severity.
    new: Changes
    resolved: Changes
    new_failure: bool
    not_updated: int
    issue: str  # Empty when its number is unknown.

    @property
    def name(self) -> str:
        return display_name(self.repo)

    @property
    def pending(self) -> int:
        return sum(self.severities.values())

    @property
    def up_to_date(self) -> bool:
        """A repository that was not analysed completely is never taken for a clean one."""
        return self.status is ScanStatus.OK and not self.pending

    @property
    def status_text(self) -> str:
        note = _ANALYSIS_NOTE.get(self.status, "")
        return f"Por actualizar ({note})" if note else "Por actualizar"

    @property
    def pending_text(self) -> str:
        amounts = ", ".join(
            f"{self.severities[s]} {s.name}" for s in sorted(self.severities, reverse=True)
        )
        return f"{self.pending} ({amounts})"

    @property
    def new_text(self) -> str:
        return self._changes_text(self.new)

    @property
    def resolved_text(self) -> str:
        return self._changes_text(self.resolved)

    def _changes_text(self, changes: Changes) -> str:
        if not changes.count:
            return self._nothing
        named = ", ".join(changes.packages[:_PACKAGES_NAMED])
        rest = len(changes.packages) - _PACKAGES_NAMED
        return f"{changes.count} ({named}{f' y {rest} más' if rest > 0 else ''})"

    @property
    def _nothing(self) -> str:
        """A zero is printed only for a complete scan: elsewhere it would read as clean."""
        return "0" if self.status is ScanStatus.OK else "-"


def display_name(repo: str) -> str:
    return f"{repo} (todo el dueño)" if repo.endswith(UNLISTED) else repo


def repository_rows(
    snapshot: Snapshot,
    plan: AlertPlan,
    *,
    severity_min: Severity,
    issues: Mapping[str, int],
) -> tuple[RepositoryRow, ...]:
    """`issues` maps a lowercase repository name to the number of the issue it keeps."""
    groups = actionable(snapshot.findings, severity_min)

    def row(repository: RepositoryState) -> RepositoryRow:
        key = repository.repo.lower()
        own: Groups = {k: rows for k, rows in groups.items() if k[0] == key}
        number = issues.get(key)
        return RepositoryRow(
            repo=repository.repo,
            status=repository.status,
            severities=Counter(max(t.finding.severity for t in rows) for rows in own.values()),
            # Most severe first, so that the few names shown are the ones that matter.
            new=_changes(
                _of(plan.new_findings, key),
                order=lambda k: (-max(t.finding.severity for t in own[k]), k[2]),
            ),
            # Gone from the dataset, so only the name is left to order them by.
            resolved=_changes(_of(plan.resolved, key), order=lambda k: k[2]),
            new_failure=key in plan.new_failures,
            not_updated=sum(
                all(t.state is FindingState.NOT_UPDATED for t in rows) for rows in own.values()
            ),
            issue=issue_url(repository.repo, number) if number else "",
        )

    return tuple(sorted(map(row, snapshot.repositories), key=_position))


def _of(findings: Collection[Identity], repo: str) -> tuple[Identity, ...]:
    return tuple(key for key in findings if key[0] == repo)


def _changes(
    findings: Collection[Identity], *, order: Callable[[Identity], Any]
) -> Changes:
    # The identity breaks ties, so that the same run always gives the same text.
    ordered = sorted(findings, key=lambda k: (order(k), k))
    return Changes(len(ordered), tuple(dict.fromkeys(single_line(k[2]) for k in ordered)))


def _position(row: RepositoryRow) -> tuple[bool, int, bool, tuple[int, ...], int, str]:
    """News first, then by severity."""
    news = row.new.count or row.resolved.count or row.new_failure
    severities = tuple(-row.severities.get(s, 0) for s in sorted(Severity, reverse=True))
    return (
        not news,
        -row.new.count,
        not row.new_failure,
        severities,
        -row.resolved.count,
        row.repo.lower(),
    )
