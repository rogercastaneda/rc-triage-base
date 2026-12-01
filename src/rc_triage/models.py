from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, StrEnum

OWNER_PATTERN = r"[A-Za-z0-9][A-Za-z0-9-]*"
_REPO_PATTERN = re.compile(rf"(?P<owner>{OWNER_PATTERN})/(?P<name>[A-Za-z0-9._-]+)")


class Severity(IntEnum):
    UNKNOWN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class ScanStatus(StrEnum):
    OK = "ok"
    PARTIAL = "partial"
    NO_COVERAGE = "no_coverage"
    FAILED = "failed"


class FindingState(StrEnum):
    NEW = "new"
    EXISTING = "existing"
    NOT_UPDATED = "not_updated"


class StepError(Exception):
    """Expected failure of an external step. The message must never carry credentials."""


@dataclass(frozen=True)
class RepoRef:
    owner: str
    name: str

    @classmethod
    def parse(cls, value: str) -> RepoRef:
        match = _REPO_PATTERN.fullmatch(value)
        if match is None or match["name"] in {".", ".."}:
            # The value is not echoed: it may be a URL carrying a token.
            raise ValueError("repositorio inválido, se espera dueño/nombre")
        return cls(match["owner"], match["name"])

    def __str__(self) -> str:
        return f"{self.owner}/{self.name}"


@dataclass(frozen=True)
class RepoInfo:
    ref: RepoRef
    archived: bool
    fork: bool


@dataclass(frozen=True)
class ScanJob:
    repo: RepoRef
    branch: str | None
    token_env: str


@dataclass(frozen=True)
class Notice:
    repo: str
    reason: str


@dataclass(frozen=True)
class Target:
    lockfile: str
    ecosystem: str
    packages: int
    dev_packages: int


@dataclass(frozen=True)
class Finding:
    repo: str
    branch: str
    lockfile: str
    ecosystem: str
    package: str
    installed_version: str
    fixed_version: str
    has_fix: bool
    vulnerability_id: str
    vendor_ids: tuple[str, ...]
    severity: Severity
    title: str
    url: str
    dev: bool
    scanned_at: datetime


@dataclass(frozen=True)
class ScannerInfo:
    version: str
    db_updated_at: str


@dataclass(frozen=True)
class ScanResult:
    repo: str
    status: ScanStatus
    scanned_at: datetime
    branch: str = ""
    commit: str = ""
    scanner: ScannerInfo | None = None
    targets: tuple[Target, ...] = ()
    findings: tuple[Finding, ...] = ()
    uncovered_manifests: tuple[str, ...] = ()
    error: str = ""


@dataclass(frozen=True)
class TrackedFinding:
    finding: Finding
    state: FindingState


@dataclass(frozen=True)
class PreviousDataset:
    generated_at: datetime
    repositories: tuple[str, ...]
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class RemovedRepository:
    """Known from the previous run and absent from this one. Its findings are not resolved."""

    repo: str
    findings: int


@dataclass(frozen=True)
class Comparison:
    results: tuple[ScanResult, ...]
    findings: tuple[TrackedFinding, ...]
    resolved: tuple[Finding, ...] = ()
    removed: tuple[RemovedRepository, ...] = ()
    previous_generated_at: datetime | None = None  # None means there is no previous run.
