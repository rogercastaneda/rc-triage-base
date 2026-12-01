from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase

from rc_triage.core.config import OwnerConfig
from rc_triage.models import Notice, RepoInfo, ScanJob


@dataclass(frozen=True)
class Selection:
    jobs: tuple[ScanJob, ...]
    missing: tuple[str, ...]
    notices: tuple[Notice, ...]


def select_repositories(
    owner: OwnerConfig,
    available: Sequence[RepoInfo],
    *,
    exclude_archived: bool,
    exclude_forks: bool,
) -> Selection:
    owned = {r.ref.name.lower(): r for r in available if r.ref.owner.lower() == owner.name.lower()}
    matched = [
        r
        for name, r in sorted(owned.items())
        if _matches(name, owner.include) and not _matches(name, owner.exclude)
    ]
    reasons = {
        r.ref.name.lower(): reason
        for r in matched
        if (reason := _skip_reason(r, exclude_archived, exclude_forks))
    }
    branches = {name.lower(): branch for name, branch in owner.branches.items()}
    jobs = tuple(
        ScanJob(r.ref, branches.get(r.ref.name.lower()), owner.token_env)
        for r in matched
        if r.ref.name.lower() not in reasons
    )
    # A repository named explicitly and not found must surface, otherwise it looks clean.
    missing = tuple(
        pattern
        for pattern in owner.include
        if not _is_glob(pattern)
        and pattern.lower() not in owned
        and not _matches(pattern.lower(), owner.exclude)
    )
    selected = {job.repo.name.lower() for job in jobs}
    notices = (
        *(Notice(str(owned[name].ref), reason) for name, reason in reasons.items()),
        # A pattern with no match leaves no other trace, so the owner would look clean.
        *(
            Notice(f"{owner.name}/{pattern}", "ningún repositorio accesible coincide con el patrón")
            for pattern in owner.include
            if _is_glob(pattern) and not any(_matches(name, (pattern,)) for name in owned)
        ),
        *(
            Notice(f"{owner.name}/{name}", "tiene rama configurada pero no está seleccionado")
            for name in owner.branches
            if name.lower() not in selected
        ),
    )
    return Selection(jobs, missing, notices)


def _matches(name: str, patterns: Sequence[str]) -> bool:
    return any(fnmatchcase(name.lower(), pattern.lower()) for pattern in patterns)


def _is_glob(pattern: str) -> bool:
    return any(character in pattern for character in "*?[")


def _skip_reason(repo: RepoInfo, exclude_archived: bool, exclude_forks: bool) -> str:
    if exclude_archived and repo.archived:
        return "omitido: archivado"
    if exclude_forks and repo.fork:
        return "omitido: es un fork"
    return ""
