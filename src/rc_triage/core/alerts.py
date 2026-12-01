"""Compares a run with the last email: what changed, and whether today's email is still due.

The state is what the last accepted email reported. It is replaced only after another one is
accepted, so what could not be verified is carried over instead of being reported as new later.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

from rc_triage.core.actionable import Groups, actionable, by_identity
from rc_triage.core.compare import Identity
from rc_triage.core.notification_state import NotificationState
from rc_triage.core.snapshot import UNLISTED, RepositoryState, Snapshot
from rc_triage.models import FindingState, ScanStatus, Severity


@dataclass(frozen=True)
class AlertPlan:
    """Without a previous email there is nothing to compare with: every set of changes is empty."""

    day: date  # Of this email, in the configured time zone.
    previous: NotificationState | None  # None: no email was ever accepted.
    new_findings: frozenset[Identity]
    resolved: frozenset[Identity]
    no_longer_actionable: frozenset[Identity]
    new_failures: frozenset[str]
    after_send: NotificationState

    @property
    def initial(self) -> bool:
        return self.previous is None

    @property
    def already_sent(self) -> bool:
        return self.previous is not None and self.previous.sent_on == self.day

    @property
    def should_send(self) -> bool:
        return not self.already_sent


def failing_repositories(snapshot: Snapshot) -> tuple[RepositoryState, ...]:
    """A failed owner stands for all of its repositories."""
    failed = tuple(r for r in snapshot.repositories if r.status is ScanStatus.FAILED)
    owners = {_owner(r.repo) for r in failed if r.repo.endswith(UNLISTED)}
    return tuple(
        r for r in failed if r.repo.endswith(UNLISTED) or _owner(r.repo) not in owners
    )


def plan_alerts(
    snapshot: Snapshot,
    previous: NotificationState | None,
    *,
    day: date,
    severity_min: Severity,
) -> AlertPlan:
    current = frozenset(actionable(snapshot.findings, severity_min))
    failing = frozenset(r.repo.lower() for r in failing_repositories(snapshot))
    reported = previous.findings if previous else frozenset()
    reported_failures = previous.failures if previous else frozenset()
    listed = by_identity(snapshot.findings)
    statuses = {r.repo.lower(): r.status for r in snapshot.repositories}
    gone = reported - current
    unverified = frozenset(
        key for key in gone if not _verifiable(key, listed, statuses, failing)
    )
    # Verifiable, absent from the dataset and with its repository in the run: it was analysed.
    resolved = frozenset(
        key for key in gone - unverified if key not in listed and key[0] in statuses
    )
    hidden_failures = frozenset(k for k in reported_failures if _hidden(k, failing))
    return AlertPlan(
        day=day,
        previous=previous,
        new_findings=frozenset() if previous is None else current - reported,
        resolved=resolved,
        no_longer_actionable=gone - unverified - resolved,
        new_failures=frozenset() if previous is None else failing - reported_failures,
        after_send=NotificationState(day, current | unverified, failing | hidden_failures),
    )


def _verifiable(
    key: Identity,
    listed: Groups,
    statuses: Mapping[str, ScanStatus],
    failing: frozenset[str],
) -> bool:
    """Whether this run can tell what became of a finding that is no longer actionable."""
    if rows := listed.get(key):
        # Only carried over: nothing looked at it again, so nothing says it changed.
        return any(t.state is not FindingState.NOT_UPDATED for t in rows)
    repo = key[0]
    if status := statuses.get(repo):
        return status is ScanStatus.OK
    # Absent from the run: removed from it, unless its owner could not be listed.
    return not _hidden(repo, failing)


def _hidden(repo: str, failing: frozenset[str]) -> bool:
    """Behind its failed owner: nothing is known about it."""
    return f"{_owner(repo)}{UNLISTED}" in failing


def _owner(repo: str) -> str:
    return repo.partition("/")[0].lower()
