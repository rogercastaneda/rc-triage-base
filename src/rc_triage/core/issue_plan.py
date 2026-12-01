"""Decides what to do with the issue of one repository, given the issues it already has."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from rc_triage.core.issue_body import (
    closed_body,
    findings_body,
    incomplete_body,
    issue_title,
    marked_repository,
)
from rc_triage.core.issue_targets import IssueTarget
from rc_triage.core.links import CentralLinks
from rc_triage.core.snapshot import RepositoryState
from rc_triage.models import ScanStatus, Severity

LABEL = "rc-triage"


@dataclass(frozen=True)
class ExistingIssue:
    number: int
    title: str
    body: str
    is_open: bool
    labels: tuple[str, ...] = ()
    assignees: tuple[str, ...] = ()


class IssueAction(StrEnum):
    CREATE = "creada"
    UPDATE = "actualizada"
    REOPEN = "reabierta"
    CLOSE = "cerrada"


@dataclass(frozen=True)
class IssueChange:
    action: IssueAction
    repo: str
    number: int | None  # None only for a creation.
    fields: Mapping[str, Any]  # Body of the API request.


@dataclass(frozen=True)
class RepositoryPlan:
    """At most one of the three is set. None of them: there is no issue to keep."""

    change: IssueChange | None = None
    unchanged: int | None = None  # Open and up to date: nothing to write.
    ambiguous: tuple[int, ...] = ()  # Several issues claim the repository.

    @property
    def open_number(self) -> int | None:
        """Of an existing issue that is open, or about to be reopened."""
        if self.change is None:
            return self.unchanged
        return None if self.change.action is IssueAction.CLOSE else self.change.number


@dataclass(frozen=True)
class IssueReport:
    """What was actually done in a run."""

    done: tuple[tuple[str, IssueAction, int], ...] = ()
    unchanged: int = 0
    pending: tuple[str, ...] = ()  # Repositories left for the next run.
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def plan_issue(
    target: IssueTarget,
    existing: Sequence[ExistingIssue],
    *,
    severity_min: Severity,
    assignee: str,
    links: CentralLinks,
) -> RepositoryPlan:
    """`existing` holds every issue of that repository, open and closed. Those that do not
    claim it are never touched.
    """
    repository = target.repository
    key = repository.repo.lower()
    matches = tuple(
        i for i in existing if marked_repository(i.body, labelled=_labelled(i)) == key
    )
    if len(matches) > 1:
        return RepositoryPlan(ambiguous=tuple(sorted(i.number for i in matches)))
    issue = matches[0] if matches else None
    if target.findings:
        body = findings_body(repository, target.findings, severity_min=severity_min, links=links)
        change = _open_change(repository.repo, issue, body, assignee)
    elif issue is not None and issue.is_open:
        change = _empty_change(repository, issue, links)
    else:
        return RepositoryPlan()
    if change is None and issue is not None:
        return RepositoryPlan(unchanged=issue.number)
    return RepositoryPlan(change=change)


def _open_change(
    repo: str, issue: ExistingIssue | None, body: str, assignee: str
) -> IssueChange | None:
    title = issue_title(repo)
    if issue is None:
        fields: dict[str, Any] = {"title": title, "body": body, "labels": [LABEL]}
        if assignee:
            fields["assignees"] = [assignee]
        return IssueChange(IssueAction.CREATE, repo, None, fields)
    if issue.is_open:
        return _update(repo, issue, title, body)
    fields = _content(issue, title, body) | {"state": "open", "state_reason": "reopened"}
    # Only when opening: later reassignments by hand are respected.
    if assignee:
        fields["assignees"] = list(dict.fromkeys((*issue.assignees, assignee)))
    return IssueChange(IssueAction.REOPEN, repo, issue.number, fields)


def _empty_change(
    repository: RepositoryState, issue: ExistingIssue, links: CentralLinks
) -> IssueChange | None:
    title = issue_title(repository.repo)
    # A partial or uncovered scan cannot tell that nothing is left.
    if repository.status is not ScanStatus.OK:
        return _update(repository.repo, issue, title, incomplete_body(repository, links))
    fields = _content(issue, title, closed_body(repository.repo, links))
    fields |= {"state": "closed", "state_reason": "completed"}
    return IssueChange(IssueAction.CLOSE, repository.repo, issue.number, fields)


def _update(repo: str, issue: ExistingIssue, title: str, body: str) -> IssueChange | None:
    if _labelled(issue) and title == issue.title and _normalized(body) == _normalized(issue.body):
        return None
    return IssueChange(IssueAction.UPDATE, repo, issue.number, _content(issue, title, body))


def _labelled(issue: ExistingIssue) -> bool:
    return LABEL.lower() in (label.lower() for label in issue.labels)


def _content(issue: ExistingIssue, title: str, body: str) -> dict[str, Any]:
    # The API replaces the whole list of labels.
    labels = list(dict.fromkeys((*issue.labels, LABEL)))
    return {"title": title, "body": body, "labels": labels}


def _normalized(body: str) -> str:
    return body.replace("\r\n", "\n").rstrip()
