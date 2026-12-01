from collections.abc import Mapping
from datetime import datetime
from typing import Any

from rc_triage.models import Finding, PreviousDataset, Severity

_TEXT_FIELDS = (
    "repo", "branch", "lockfile", "ecosystem", "package", "installed_version",
    "fixed_version", "vulnerability_id", "title", "url",
)


class DatasetError(ValueError):
    """The previous dataset cannot be trusted. The message never quotes its content."""


def parse_dataset(data: object) -> PreviousDataset:
    """Strict on what the comparison needs: a damaged dataset must not pass as an empty one."""
    root = _object(data, "el documento")
    repositories = (
        _text(_object(item, where), "repo", where)
        for where, item in _items(root, "repositories")
    )
    return PreviousDataset(
        generated_at=_date(root, "generated_at", "el documento"),
        repositories=tuple(repositories),
        findings=tuple(_finding(item, where) for where, item in _items(root, "findings")),
    )


def _finding(item: object, where: str) -> Finding:
    raw = _object(item, where)
    vendor_ids = raw.get("vendor_ids")
    if not isinstance(vendor_ids, list) or not all(isinstance(v, str) for v in vendor_ids):
        raise _invalid(where, "vendor_ids")
    severity = _text(raw, "severity", where)
    if severity not in Severity.__members__:
        raise _invalid(where, "severity")
    return Finding(
        **{name: _text(raw, name, where) for name in _TEXT_FIELDS},
        has_fix=_boolean(raw, "has_fix", where),
        vendor_ids=tuple(vendor_ids),
        severity=Severity[severity],
        dev=_boolean(raw, "dev", where),
        scanned_at=_date(raw, "scanned_at", where),
    )


def _items(root: Mapping[str, Any], key: str) -> list[tuple[str, object]]:
    value = root.get(key)
    if not isinstance(value, list):
        raise _invalid("el documento", key)
    return [(f"{key}[{index}]", item) for index, item in enumerate(value)]


def _object(value: object, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise DatasetError(f"{where} no es un objeto")
    return value


def _text(raw: Mapping[str, Any], key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str):
        raise _invalid(where, key)
    return value


def _boolean(raw: Mapping[str, Any], key: str, where: str) -> bool:
    value = raw.get(key)
    if not isinstance(value, bool):
        raise _invalid(where, key)
    return value


def _date(raw: Mapping[str, Any], key: str, where: str) -> datetime:
    try:
        return datetime.fromisoformat(_text(raw, key, where))
    except DatasetError:
        raise
    except ValueError:
        raise _invalid(where, key) from None


def _invalid(where: str, key: str) -> DatasetError:
    return DatasetError(f"{where}: falta {key} o no es válido")
