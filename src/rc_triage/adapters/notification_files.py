"""The files the notifications keep: the state and the numbers of the issues."""

from collections.abc import Mapping
from pathlib import Path

from rc_triage.adapters.json_file import read_json
from rc_triage.adapters.store import write_json
from rc_triage.core.notification_state import (
    NotificationState,
    StateError,
    parse_state,
    to_state_document,
)


def load_state(path: Path) -> NotificationState | None:
    """None only when there is no file, which means nothing was ever notified."""
    found = read_json(path, StateError)
    if found is None:
        return None
    try:
        return parse_state(found[0])
    except StateError as error:
        raise StateError(f"{path}: {error}") from None


def save_state(state: NotificationState, path: Path) -> None:
    write_json(to_state_document(state), path)


def save_issue_numbers(numbers: Mapping[str, int], path: Path) -> None:
    write_json(dict(sorted(numbers.items())), path)


def load_issue_numbers(path: Path) -> dict[str, int]:
    """Only used to add links: without them the email is still worth sending."""
    try:
        found = read_json(path, ValueError)
    except ValueError:
        return {}
    document = found[0] if found else None
    if not isinstance(document, dict):
        return {}
    return {repo: number for repo, number in document.items() if type(number) is int}
