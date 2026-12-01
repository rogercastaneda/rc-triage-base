"""The stored state: absent is the first time, anything unreadable is an error."""

import json
from datetime import date

import pytest
from builders import TODAY, seen, snapshot

from rc_triage.adapters.notification_files import (
    load_issue_numbers,
    load_state,
    save_issue_numbers,
    save_state,
)
from rc_triage.adapters.snapshot_file import load_snapshot
from rc_triage.core.alerts import plan_alerts
from rc_triage.core.notification_state import NotificationState, StateError
from rc_triage.core.previous import DatasetError
from rc_triage.models import Severity

VALID = {"version": 2, "sent_on": "2026-01-15", "findings": [], "failures": []}
# As written before the email became daily.
UNDATED = {"version": 1, "revision": 2, "findings": [], "failures": []}
FINDING = {"repo": "a/b", "lockfile": "l", "package": "p", "vulnerability_id": "v"}


def test_missing_file_is_the_first_time(tmp_path):
    assert load_state(tmp_path / "notifications.json") is None


def test_state_survives_a_round_trip(tmp_path):
    data = snapshot(seen(), seen(vulnerability_id="CVE-2"))
    state = plan_alerts(data, None, day=TODAY, severity_min=Severity.HIGH).after_send
    state = NotificationState(state.sent_on, state.findings, frozenset({"acme/*"}))
    path = tmp_path / "notifications.json"

    save_state(state, path)

    assert load_state(path) == state
    document = json.loads(path.read_text("utf-8"))
    assert sorted(document) == ["failures", "findings", "sent_on", "version"]
    assert (document["version"], document["sent_on"]) == (2, "2026-01-15")


def test_version_1_is_the_last_report_without_a_day(tmp_path):
    path = tmp_path / "notifications.json"
    document = UNDATED | {"findings": [FINDING], "failures": ["a/c"]}
    path.write_text(json.dumps(document), "utf-8")

    assert load_state(path) == NotificationState(
        None, frozenset({("a/b", "l", "p", "v")}), frozenset({"a/c"})
    )


def test_stored_day_is_read(tmp_path):
    path = tmp_path / "notifications.json"
    path.write_text(json.dumps(VALID | {"sent_on": "2026-12-02"}), "utf-8")

    assert load_state(path).sent_on == date(2026, 12, 2)


def test_state_without_a_day_is_never_written(tmp_path):
    path = tmp_path / "notifications.json"

    with pytest.raises(StateError):
        save_state(NotificationState(None), path)

    assert not path.exists()


@pytest.mark.parametrize(
    "content",
    [b"", b"{", b"\xff", b"null", b"[]", b"{}"]
    + [
        json.dumps(base | change).encode()
        for base in (VALID, UNDATED)
        for change in (
            {"version": 3}, {"version": 0}, {"version": True}, {"version": "2"},
            {"version": 2.0}, {"version": None}, {"findings": {}}, {"findings": ["a"]},
            {"findings": [FINDING | {"package": None}]},
            {"findings": [{k: v for k, v in FINDING.items() if k != "repo"}]},
            {"failures": None}, {"failures": [1]},
        )
    ]
    + [
        json.dumps(VALID | {"sent_on": value}).encode()
        for value in (None, "", 20260115, "20260115", "2026-02-30", "2026-01-15T10:00:00")
    ]
    + [
        json.dumps({k: v for k, v in VALID.items() if k != "sent_on"}).encode(),
        json.dumps(UNDATED | {"version": 2}).encode(),
        json.dumps(VALID | {"version": 1}).encode(),
    ]
    + [
        json.dumps(UNDATED | {"revision": value}).encode() for value in (-1, "2", None, True)
    ],
)
def test_state_that_cannot_be_understood_is_an_error_never_the_first_time(tmp_path, content):
    path = tmp_path / "notifications.json"
    path.write_bytes(content)

    with pytest.raises(StateError):
        load_state(path)


def test_state_that_cannot_be_opened_is_an_error(tmp_path):
    (tmp_path / "directory").mkdir()
    (tmp_path / "dangling").symlink_to(tmp_path / "nowhere")

    for name in ("directory", "dangling"):
        with pytest.raises(StateError):
            load_state(tmp_path / name)


def test_issue_numbers_are_optional(tmp_path):
    path = tmp_path / "issues.json"

    assert load_issue_numbers(path) == {}
    save_issue_numbers({"a/b": 3}, path)
    assert load_issue_numbers(path) == {"a/b": 3}
    path.write_text("{", "utf-8")
    assert load_issue_numbers(path) == {}


def document(**changes):
    return {
        "generated_at": "2026-01-15T12:00:00+00:00",
        "repositories": [{"repo": "acme/*", "status": "failed", "branch": "", "error": "x"}],
        "findings": [],
    } | changes


def test_dataset_without_what_the_notifications_need_is_rejected(tmp_path):
    path = tmp_path / "findings.json"
    repository = {"repo": "acme/web", "status": "ok", "branch": "main", "error": ""}
    finding = {
        "repo": "acme/web", "branch": "main", "lockfile": "l", "ecosystem": "npm",
        "package": "p", "installed_version": "1", "fixed_version": "2", "has_fix": True,
        "vulnerability_id": "v", "vendor_ids": [], "severity": "HIGH", "title": "", "url": "",
        "dev": False, "scanned_at": "2026-01-15T12:00:00+00:00",
    }
    invalid = [
        {"repositories": [repository | {"status": "clean"}]},
        {"repositories": [{k: v for k, v in repository.items() if k != "status"}]},
        {"repositories": [repository | {"repo": "../../x"}]},
        {"repositories": [repository | {"repo": "acme/web -->"}]},
        {"findings": [finding]},  # The format of an earlier phase has no state.
        {"findings": [finding | {"state": "gone"}]},
    ]
    for changes in invalid:
        path.write_text(json.dumps(document(**changes)), "utf-8")
        with pytest.raises(DatasetError):
            load_snapshot(path)

    path.write_text(json.dumps(document(findings=[finding | {"state": "new"}])), "utf-8")
    loaded = load_snapshot(path)
    assert [t.state.value for t in loaded.findings] == ["new"]
    assert [r.repo for r in loaded.repositories] == ["acme/*"]


def test_missing_dataset_is_an_error(tmp_path):
    with pytest.raises(DatasetError):
        load_snapshot(tmp_path / "findings.json")
