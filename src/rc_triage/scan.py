import tempfile
from collections.abc import Collection
from datetime import datetime
from pathlib import Path

from rc_triage.adapters.git import shallow_clone
from rc_triage.adapters.trivy import prepare_database, scan_filesystem
from rc_triage.core.coverage import coverage_status, uncovered_manifests
from rc_triage.core.parser import parse_report
from rc_triage.models import RepoRef, ScannerInfo, ScanResult, ScanStatus, StepError


def prepare_scanner(hidden_env: Collection[str]) -> ScannerInfo:
    with tempfile.TemporaryDirectory(prefix="rc-triage-") as temporary:
        return prepare_database(Path(temporary), hidden_env=hidden_env)


def failed_result(repo: str, error: str, scanned_at: datetime, branch: str = "") -> ScanResult:
    return ScanResult(
        repo=repo,
        status=ScanStatus.FAILED,
        scanned_at=scanned_at,
        branch=branch,
        error=error,
    )


def scan_repository(
    repo: RepoRef,
    *,
    branch: str | None,
    token: str,
    hidden_env: Collection[str],
    scanner: ScannerInfo,
    scanned_at: datetime,
) -> ScanResult:
    with tempfile.TemporaryDirectory(prefix="rc-triage-") as temporary:
        work_dir = Path(temporary)
        source = work_dir / "repo"
        try:
            checkout = shallow_clone(
                f"https://github.com/{repo}.git", source, branch=branch, token=token
            )
            report = scan_filesystem(source, work_dir, hidden_env=hidden_env)
        except StepError as error:
            return failed_result(str(repo), str(error), scanned_at, branch or "")
    # A tag leaves HEAD detached: its name is kept so that changing tags counts as changing branch.
    name = branch if branch and checkout.branch == "HEAD" else checkout.branch
    targets, findings = parse_report(report, repo=str(repo), branch=name, scanned_at=scanned_at)
    uncovered = uncovered_manifests(checkout.files, [t.lockfile for t in targets])
    return ScanResult(
        repo=str(repo),
        status=coverage_status(targets, uncovered),
        scanned_at=scanned_at,
        branch=name,
        commit=checkout.commit,
        scanner=scanner,
        targets=targets,
        findings=findings,
        uncovered_manifests=uncovered,
    )
