"""Which repositories of a run may get their issue, and with which token."""

from collections.abc import Sequence
from dataclasses import dataclass

from rc_triage.core.actionable import Groups, actionable
from rc_triage.core.compare import UNLISTED
from rc_triage.core.config import OwnerConfig
from rc_triage.core.snapshot import RepositoryState, Snapshot
from rc_triage.models import ScanStatus, Severity


@dataclass(frozen=True)
class IssueTarget:
    repository: RepositoryState
    findings: Groups  # Its actionable ones.


@dataclass(frozen=True)
class IssueTargets:
    repositories: tuple[IssueTarget, ...]
    failed: tuple[str, ...]  # Left untouched: this run says nothing about them.


@dataclass(frozen=True)
class RepositorySettings:
    """What GitHub says about a repository, asked before writing in it."""

    private: bool
    has_issues: bool

    @property
    def refusal(self) -> str:
        """Why no issue may be opened or edited there. Empty when it may."""
        if not self.private:
            # An issue there would publish the vulnerabilities.
            return "no es privado"
        return "" if self.has_issues else "tiene las issues desactivadas"


def issue_targets(snapshot: Snapshot, *, severity_min: Severity) -> IssueTargets:
    """A repository is left out when its scan failed or its owner could not be listed."""
    unlisted = {
        _owner(r.repo)
        for r in snapshot.repositories
        if r.repo.endswith(UNLISTED) and r.status is ScanStatus.FAILED
    }
    groups = actionable(snapshot.findings, severity_min)
    targets: list[IssueTarget] = []
    failed: list[str] = []
    for repository in sorted(snapshot.repositories, key=lambda r: r.repo.lower()):
        if repository.status is ScanStatus.FAILED or _owner(repository.repo) in unlisted:
            failed.append(repository.repo)
        elif not repository.repo.endswith(UNLISTED):
            key = repository.repo.lower()
            own = {k: rows for k, rows in groups.items() if k[0] == key}
            targets.append(IssueTarget(repository, own))
    return IssueTargets(tuple(targets), tuple(failed))


def token_variable(repo: str, owners: Sequence[OwnerConfig]) -> str:
    """The token of its owner and no other. Empty when the owner is not configured."""
    owner = _owner(repo)
    return next((o.token_env for o in owners if o.name.lower() == owner), "")


def _owner(repo: str) -> str:
    return repo.partition("/")[0].lower()
