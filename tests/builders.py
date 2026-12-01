from datetime import UTC, date, datetime, timedelta

from rc_triage.core.snapshot import RepositoryState, Snapshot
from rc_triage.models import (
    Finding,
    FindingState,
    PreviousDataset,
    ScanResult,
    ScanStatus,
    Severity,
    TrackedFinding,
)

BEFORE = datetime(2026, 1, 8, 12, 0, tzinfo=UTC)
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
TODAY = date(2026, 1, 15)  # Of an email.
YESTERDAY = TODAY - timedelta(days=1)


def finding(repo="acme/web", **overrides):
    values = {
        "repo": repo,
        "branch": "main",
        "lockfile": "package-lock.json",
        "ecosystem": "npm",
        "package": "left-pad",
        "installed_version": "1.0.0",
        "fixed_version": "1.0.1",
        "has_fix": True,
        "vulnerability_id": "CVE-0000-0001",
        "vendor_ids": (),
        "severity": Severity.HIGH,
        "title": "",
        "url": "",
        "dev": False,
        "scanned_at": NOW,
    }
    return Finding(**values | overrides)


def old(repo="acme/web", **overrides):
    """A finding as stored by the previous run."""
    return finding(repo, **{"scanned_at": BEFORE} | overrides)


def result(repo="acme/web", status=ScanStatus.OK, findings=(), **overrides):
    values = {"branch": "" if status is ScanStatus.FAILED else "main"} | overrides
    return ScanResult(repo, status, NOW, findings=tuple(findings), **values)


def previous(*findings, repositories=None):
    names = tuple(dict.fromkeys(f.repo for f in findings))
    return PreviousDataset(BEFORE, names if repositories is None else repositories, findings)


def seen(state=FindingState.EXISTING, **overrides):
    """A finding as listed by the dataset of the current run."""
    maker = old if state is FindingState.NOT_UPDATED else finding
    return TrackedFinding(maker(**overrides), state)


def repository(repo="acme/web", status=ScanStatus.OK, **overrides):
    values = {"branch": "" if status is ScanStatus.FAILED else "main"} | overrides
    return RepositoryState(repo, status, **values)


def snapshot(*findings, repositories=None, generated_at=NOW):
    """Without explicit repositories, every repository with findings was scanned completely."""
    if repositories is None:
        names = dict.fromkeys(t.finding.repo for t in findings) or ("acme/web",)
        repositories = tuple(repository(name) for name in names)
    return Snapshot(generated_at, tuple(repositories), findings)
