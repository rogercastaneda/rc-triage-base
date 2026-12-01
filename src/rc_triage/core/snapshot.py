"""The dataset of the current run, as the notifications read it."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from rc_triage.core.compare import UNLISTED
from rc_triage.core.previous import DatasetError, parse_dataset
from rc_triage.models import FindingState, RepoRef, ScanStatus, TrackedFinding


@dataclass(frozen=True)
class RepositoryState:
    repo: str  # owner/name, or owner/* when the owner could not be listed.
    status: ScanStatus
    branch: str = ""
    error: str = ""


@dataclass(frozen=True)
class Snapshot:
    generated_at: datetime
    repositories: tuple[RepositoryState, ...]
    findings: tuple[TrackedFinding, ...]


def parse_snapshot(data: object) -> Snapshot:
    """Stricter than the comparison needs: closing an issue depends on the status."""
    dataset = parse_dataset(data)  # Validates the objects read below.
    root: Mapping[str, Any] = data  # type: ignore[assignment]
    states = (
        _member(FindingState, item, "state", f"findings[{index}]")
        for index, item in enumerate(root["findings"])
    )
    return Snapshot(
        generated_at=dataset.generated_at,
        repositories=tuple(
            _repository(item, f"repositories[{index}]")
            for index, item in enumerate(root["repositories"])
        ),
        findings=tuple(map(TrackedFinding, dataset.findings, states)),
    )


def _repository(raw: Mapping[str, Any], where: str) -> RepositoryState:
    name = raw["repo"]
    # Names end up in file names and in hidden markers. In owner/* only the owner varies.
    checked = f"{name.removesuffix(UNLISTED)}/all" if name.endswith(UNLISTED) else name
    try:
        RepoRef.parse(checked)
    except ValueError:
        raise _invalid(where, "repo") from None
    return RepositoryState(
        repo=name,
        status=_member(ScanStatus, raw, "status", where),
        branch=_text(raw, "branch", where),
        error=_text(raw, "error", where),
    )


def _member[E: (ScanStatus, FindingState)](
    kind: type[E], raw: Mapping[str, Any], key: str, where: str
) -> E:
    try:
        return kind(_text(raw, key, where))
    except DatasetError:
        raise
    except ValueError:
        raise _invalid(where, key) from None


def _text(raw: Mapping[str, Any], key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str):
        raise _invalid(where, key)
    return value


def _invalid(where: str, key: str) -> DatasetError:
    return DatasetError(f"{where}: falta {key} o no es válido")
