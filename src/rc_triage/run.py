from collections.abc import Callable, Collection, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime

from rc_triage.adapters.github import environment_token, list_repositories, resolve_token
from rc_triage.core.config import Config
from rc_triage.core.selection import select_repositories
from rc_triage.core.workflow_config import TOKEN_SLOTS
from rc_triage.models import (
    Notice,
    RepoInfo,
    ScanJob,
    ScannerInfo,
    ScanResult,
    StepError,
)
from rc_triage.scan import failed_result, prepare_scanner, scan_repository

Progress = Callable[[int, int, ScanResult], None]


@dataclass(frozen=True)
class RunOutcome:
    results: tuple[ScanResult, ...]
    notices: tuple[Notice, ...]
    scanner: ScannerInfo


@dataclass(frozen=True)
class _Discovery:
    jobs: tuple[ScanJob, ...]
    failures: tuple[ScanResult, ...]
    notices: tuple[Notice, ...]


def hidden_variables(token_envs: Collection[str]) -> frozenset[str]:
    # The workflow fills every slot that has a secret, also one that no owner uses.
    return frozenset({"GH_TOKEN", "GITHUB_TOKEN", *TOKEN_SLOTS, *token_envs})


def run_all(
    config: Config, *, scanned_at: datetime, on_result: Progress, unattended: bool = False
) -> RunOutcome:
    """Raises StepError only when the scanner cannot start; repository failures are results."""
    hidden_env = hidden_variables([o.token_env for o in config.owners])
    scanner = prepare_scanner(hidden_env)
    read_token = environment_token if unattended else resolve_token
    tokens = {env: read_token(env) for env in {o.token_env for o in config.owners}}
    discovery = _discover(config, tokens, scanned_at, unattended=unattended)

    def scan(job: ScanJob) -> ScanResult:
        try:
            return scan_repository(
                job.repo,
                branch=job.branch,
                token=tokens[job.token_env],
                hidden_env=hidden_env,
                scanner=scanner,
                scanned_at=scanned_at,
            )
        except Exception as error:  # One repository must never abort the whole run.
            detail = f"error inesperado: {type(error).__name__}: {error}"
            return failed_result(str(job.repo), detail, scanned_at, job.branch or "")

    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=config.concurrency) as pool:
        futures = [pool.submit(scan, job) for job in discovery.jobs]
        for done, future in enumerate(as_completed(futures), start=1):
            results.append(future.result())
            on_result(done, len(futures), results[-1])
    return RunOutcome((*discovery.failures, *results), discovery.notices, scanner)


def _discover(
    config: Config, tokens: dict[str, str], scanned_at: datetime, *, unattended: bool
) -> _Discovery:
    listings: dict[str, tuple[RepoInfo, ...]] = {}
    jobs: list[ScanJob] = []
    failures: list[ScanResult] = []
    notices: list[Notice] = []
    for owner in config.owners:
        token = tokens[owner.token_env]
        if unattended and not token:
            # The placeholder is not quoted: Actions would mask it as the secret it stands for.
            detail = (
                f"la variable {owner.token_env} no tiene un token: "
                "está vacía o conserva el valor provisional"
            )
            failures.append(failed_result(f"{owner.name}/*", detail, scanned_at))
            continue
        try:
            if token not in listings:
                listings[token] = list_repositories(token)
        except StepError as error:
            failures.append(failed_result(f"{owner.name}/*", str(error), scanned_at))
            continue
        selection = select_repositories(
            owner,
            listings[token],
            exclude_archived=config.exclude_archived,
            exclude_forks=config.exclude_forks,
        )
        jobs.extend(selection.jobs)
        notices.extend(selection.notices)
        failures.extend(
            failed_result(
                f"{owner.name}/{name}",
                f"no existe o el token de {owner.token_env} no tiene acceso",
                scanned_at,
            )
            for name in selection.missing
        )
    return _Discovery(tuple(jobs), tuple(failures), tuple(notices))
