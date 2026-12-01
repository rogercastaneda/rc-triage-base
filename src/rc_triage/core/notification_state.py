"""What the last accepted email reported. Stored next to the reports, between runs."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

from rc_triage.core.compare import Identity
from rc_triage.core.day import parse_day

STATE_FILE = "notifications.json"
_VERSION = 2
# Had a revision number instead of the day of the email.
_UNDATED_VERSION = 1
_IDENTITY_FIELDS = ("repo", "lockfile", "package", "vulnerability_id")


class StateError(ValueError):
    """The state cannot be trusted. It must never be taken for a first run."""


@dataclass(frozen=True)
class NotificationState:
    # Day in the time zone configured at that moment. None only when read from version 1, which
    # kept no day.
    sent_on: date | None
    findings: frozenset[Identity] = frozenset()
    failures: frozenset[str] = frozenset()  # Lowercase owner/name or owner/*.


def to_state_document(state: NotificationState) -> dict[str, Any]:
    """Only a state that follows an accepted email is written, so it always has its day."""
    if state.sent_on is None:
        raise StateError("no se puede guardar un estado sin la fecha del envío")
    return {
        "version": _VERSION,
        "sent_on": state.sent_on.isoformat(),
        "findings": [dict(zip(_IDENTITY_FIELDS, key)) for key in sorted(state.findings)],
        "failures": sorted(state.failures),
    }


def parse_state(data: object) -> NotificationState:
    if not isinstance(data, dict):
        raise StateError("el documento no es un objeto")
    version = data.get("version")
    if type(version) is not int or version not in (_UNDATED_VERSION, _VERSION):
        raise StateError(f"version no es {_UNDATED_VERSION} ni {_VERSION}")
    sent_on = _sent_on(data) if version == _VERSION else _undated(data)
    findings, failures = data.get("findings"), data.get("failures")
    if not isinstance(findings, list):
        raise StateError("findings no es una lista")
    if not isinstance(failures, list) or not all(isinstance(f, str) for f in failures):
        raise StateError("failures no es una lista de nombres")
    return NotificationState(sent_on, frozenset(map(_identity, findings)), frozenset(failures))


def _sent_on(data: Mapping[str, Any]) -> date:
    value = data.get("sent_on")
    if isinstance(value, str):
        try:
            return parse_day(value)
        except ValueError:
            pass
    raise StateError("sent_on no es una fecha válida")


def _undated(data: Mapping[str, Any]) -> None:
    """Version 1 is still checked as a whole, so that a damaged one is not accepted."""
    revision = data.get("revision")
    if type(revision) is not int or revision < 0:
        raise StateError("revision no es válida")


def _identity(item: object) -> Identity:
    raw: Mapping[str, Any] = item if isinstance(item, dict) else {}
    values = tuple(raw.get(name) for name in _IDENTITY_FIELDS)
    if not all(isinstance(value, str) for value in values):
        raise StateError("un elemento de findings no es válido")
    return values  # type: ignore[return-value]
