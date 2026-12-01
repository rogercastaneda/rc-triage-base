"""Brings the issue of each affected repository, kept in it, up to date with a run."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from rc_triage.adapters.github_issues import AccessError, GitHubIssues, RateLimitError
from rc_triage.core.config import NotificationConfig, OwnerConfig
from rc_triage.core.issue_plan import (
    LABEL,
    ExistingIssue,
    IssueAction,
    IssueChange,
    IssueReport,
    plan_issue,
)
from rc_triage.core.issue_targets import IssueTarget, issue_targets, token_variable
from rc_triage.core.links import CentralLinks
from rc_triage.core.snapshot import Snapshot
from rc_triage.models import RepoRef, StepError

_LABEL_COLOR = "b60205"
_LABEL_DESCRIPTION = "Dependencias vulnerables (la mantiene rc-triage)"
_PERMISSION = "Issues: Read and write"

Connect = Callable[[RepoRef, str], GitHubIssues]  # Repository and token.
ReadToken = Callable[[str], str]  # By variable name. Empty means no token.
Record = Callable[[Mapping[str, int]], None]


@dataclass(frozen=True)
class _Outcome:
    """What happened in one repository that raised no error."""

    done: tuple[IssueAction, int] | None = None
    unchanged: bool = False
    error: str = ""
    warnings: tuple[str, ...] = ()


def sync_issues(
    snapshot: Snapshot,
    settings: NotificationConfig,
    owners: Sequence[OwnerConfig],
    *,
    links: CentralLinks,
    connect: Connect,
    read_token: ReadToken,
    record: Record,
) -> IssueReport:
    """Each repository is handled with the token of its owner, and its problems stay its own.

    `record` receives the numbers of the open issues by lowercase repository name, again after
    each change, so that the email can link to them even if this stops halfway.
    """
    targets = issue_targets(snapshot, severity_min=settings.severity_min)
    numbers: dict[str, int] = {}
    done: list[tuple[str, IssueAction, int]] = []
    unchanged = 0
    pending: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []
    if targets.failed:
        warnings.append(
            f"Su issue queda como estaba porque su análisis falló: {', '.join(targets.failed)}"
        )
    limited: set[str] = set()  # Token variables that reached a rate limit.
    for target in targets.repositories:
        repo = target.repository.repo

        def opened(number: int, key: str = repo.lower()) -> None:
            numbers[key] = number
            record(numbers)

        variable = token_variable(repo, owners)
        if variable in limited:
            pending.append(repo)
            continue
        try:
            github = _client(repo, variable, connect=connect, read_token=read_token)
            outcome = _sync_repository(github, target, settings, links=links, opened=opened)
        except RateLimitError as error:
            limited.add(variable)
            pending.append(repo)
            errors.append(f"{repo}, con el token de {variable}: {error}")
        except AccessError as error:
            errors.append(
                f"{repo}: {error}. Comprueba que el token de {variable} llega a este "
                f"repositorio y tiene el permiso {_PERMISSION}"
            )
        except StepError as error:
            errors.append(f"{repo}: {error}")
        else:
            if outcome.done:
                done.append((repo, *outcome.done))
            unchanged += outcome.unchanged
            if outcome.error:
                errors.append(outcome.error)
            warnings.extend(outcome.warnings)
    return IssueReport(tuple(done), unchanged, tuple(pending), tuple(errors), tuple(warnings))


def _client(repo: str, variable: str, *, connect: Connect, read_token: ReadToken) -> GitHubIssues:
    if not variable:
        raise StepError("su dueño no está en owners, así que no hay un token para él")
    if not (token := read_token(variable)):
        raise StepError(
            f"la variable {variable} no tiene un token: está vacía o conserva el valor "
            f"provisional. Necesita uno con el permiso {_PERMISSION}"
        )
    return connect(RepoRef.parse(repo), token)


def _sync_repository(
    github: GitHubIssues,
    target: IssueTarget,
    settings: NotificationConfig,
    *,
    links: CentralLinks,
    opened: Callable[[int], None],
) -> _Outcome:
    """Nothing is written before GitHub confirms that the repository is private, nor unless all
    of its issues could be listed.
    """
    repo = target.repository.repo
    if refusal := github.settings().refusal:
        return _Outcome(warnings=(f"{repo}: {refusal}, así que no se abre ni se edita su issue",))
    plan = plan_issue(
        target,
        github.list_issues(),
        severity_min=settings.severity_min,
        assignee=settings.assignee,
        links=links,
    )
    if plan.ambiguous:
        claimants = ", ".join(f"{repo}#{n}" for n in plan.ambiguous)
        return _Outcome(
            error=f"{repo}: las issues {claimants} llevan su marca. Deja la marca (la primera "
            "línea del texto) solo en una de ellas."
        )
    if plan.open_number is not None:
        opened(plan.open_number)
    if (change := plan.change) is None:
        return _Outcome(unchanged=plan.unchanged is not None)
    github.ensure_label(LABEL, color=_LABEL_COLOR, description=_LABEL_DESCRIPTION)
    issue = _apply(github, change)
    if change.action is not IssueAction.CLOSE:
        opened(issue.number)
    return _Outcome(
        done=(change.action, issue.number), warnings=_assignment_warning(change, issue)
    )


def _apply(github: GitHubIssues, change: IssueChange) -> ExistingIssue:
    if change.number is None:
        return github.create(change.fields)
    return github.update(change.number, change.fields)


def _assignment_warning(change: IssueChange, issue: ExistingIssue) -> tuple[str, ...]:
    """GitHub ignores an assignee it cannot assign, without an error."""
    assigned = {login.lower() for login in issue.assignees}
    return tuple(
        f"GitHub no asignó la issue {change.repo}#{issue.number} a {login}. Comprueba que "
        "tiene acceso a ese repositorio."
        for login in change.fields.get("assignees", ())
        if login.lower() not in assigned
    )
