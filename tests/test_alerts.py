"""What changed since the last email, whether today's is due and what is remembered after it."""

from dataclasses import replace

import pytest
from builders import TODAY, YESTERDAY, repository, seen, snapshot

from rc_triage.core.alerts import plan_alerts
from rc_triage.core.compare import identity
from rc_triage.core.notification_state import NotificationState
from rc_triage.models import FindingState, ScanStatus, Severity

NEW, EXISTING, NOT_UPDATED = FindingState.NEW, FindingState.EXISTING, FindingState.NOT_UPDATED
INCOMPLETE = [ScanStatus.FAILED, ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE]
NOT_ACTIONABLE = [{"dev": True}, {"has_fix": False}, {"severity": Severity.MEDIUM}]


def plan(data, state, severity_min=Severity.HIGH, day=TODAY):
    return plan_alerts(data, state, day=day, severity_min=severity_min)


def key(tracked):
    return identity(tracked.finding)


def sent(*snapshots):
    """The state after yesterday's email, preceded by the ones of the earlier snapshots."""
    state = None
    for data in snapshots:
        state = plan(data, state, day=YESTERDAY).after_send
    return state


def changes(result):
    return result.new_findings, result.resolved, result.no_longer_actionable


NOTHING = (frozenset(), frozenset(), frozenset())


def test_first_email_has_nothing_to_compare_with():
    present, carried = seen(), seen(NOT_UPDATED, vulnerability_id="CVE-2")
    data = snapshot(present, carried, repositories=[repository(), failing("acme/api")])

    result = plan(data, None)

    assert result.initial and result.should_send
    assert changes(result) == NOTHING and result.new_failures == frozenset()
    assert result.after_send == NotificationState(
        TODAY, frozenset({key(present), key(carried)}), frozenset({"acme/api"})
    )


def test_first_email_is_sent_even_without_anything_to_report():
    assert plan(snapshot(), None).should_send


def test_email_is_sent_even_when_nothing_changed():
    data = snapshot(seen())

    result = plan(data, sent(data))

    assert result.should_send and changes(result) == NOTHING
    assert result.after_send == NotificationState(TODAY, frozenset({key(seen())}))


@pytest.mark.parametrize(
    "data", [snapshot(seen()), snapshot(), snapshot(seen(vulnerability_id="CVE-2"))]
)
def test_only_one_email_per_day_whatever_changed(data):
    today = plan(snapshot(seen()), None).after_send

    result = plan(data, today)

    assert result.already_sent and not result.should_send
    assert plan(data, today, day=TODAY.replace(day=16)).should_send


def test_state_without_a_day_has_not_used_up_todays_email():
    undated = NotificationState(None, frozenset({key(seen())}))

    result = plan(snapshot(seen()), undated)

    assert result.should_send and not result.initial and changes(result) == NOTHING


@pytest.mark.parametrize(
    "overrides",
    [{"dev": True}, {"has_fix": False}, {"severity": Severity.MEDIUM},
     {"severity": Severity.UNKNOWN}],
)
def test_only_actionable_findings_count(overrides):
    result = plan(snapshot(seen(NEW, **overrides)), sent(snapshot()))

    assert result.new_findings == frozenset()
    assert result.after_send.findings == frozenset()


@pytest.mark.parametrize(
    "threshold, expected", [(Severity.MEDIUM, 3), (Severity.HIGH, 2), (Severity.CRITICAL, 1)]
)
def test_threshold_is_configurable(threshold, expected):
    findings = [
        seen(vulnerability_id=s.name, severity=s)
        for s in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    ]

    assert len(plan(snapshot(*findings), sent(snapshot()), threshold).new_findings) == expected


def test_finding_absent_from_the_last_email_is_new_even_if_the_dataset_does_not_say_so():
    known, unknown = seen(), seen(EXISTING, vulnerability_id="CVE-2")

    result = plan(snapshot(known, unknown), sent(snapshot(known)))

    assert result.new_findings == {key(unknown)}


def test_move_from_development_to_production_is_new():
    state = sent(snapshot(seen(dev=True)))

    assert plan(snapshot(seen(dev=False)), state).new_findings == {key(seen())}


def test_one_production_copy_makes_the_finding_actionable():
    copies = (seen(dev=True, installed_version="1"), seen(dev=False, installed_version="2"))

    assert plan(snapshot(*copies), sent(snapshot())).new_findings == {key(seen())}


def test_copy_moving_between_environments_does_not_repeat_a_known_finding():
    state = sent(snapshot(seen(installed_version="1")))
    copies = (seen(installed_version="1", dev=True), seen(installed_version="2"))

    assert changes(plan(snapshot(*copies), state)) == NOTHING


def test_finding_that_went_away_and_came_back_between_two_emails_is_not_new():
    """The dataset calls it new, because an earlier run without email did not list it."""
    state = sent(snapshot(seen()))

    assert changes(plan(snapshot(seen(NEW)), state)) == NOTHING


def test_finding_that_is_only_not_updated_is_still_pending_and_not_new():
    state = sent(snapshot(seen()))
    data = snapshot(seen(NOT_UPDATED), repositories=[repository(status=ScanStatus.PARTIAL)])

    result = plan(data, state)

    assert changes(result) == NOTHING
    assert result.after_send.findings == state.findings


def test_absent_finding_of_a_completely_analysed_repository_is_resolved():
    state = sent(snapshot(seen()))

    result = plan(snapshot(), state)

    assert changes(result) == (frozenset(), {key(seen())}, frozenset())
    assert result.after_send.findings == frozenset()


def test_resolved_finding_that_returns_after_being_reported_is_new_again():
    resolved = sent(snapshot(seen()), snapshot())

    assert plan(snapshot(seen(NEW)), resolved).new_findings == {key(seen())}


def test_repository_names_are_matched_without_case():
    state = sent(snapshot(seen()))
    data = snapshot(repositories=[repository("Acme/Web")])

    assert plan(data, state).resolved == {key(seen())}


@pytest.mark.parametrize("status", INCOMPLETE)
def test_absent_finding_of_an_incomplete_repository_is_neither_and_is_kept(status):
    state = sent(snapshot(seen()))

    unknown = plan(snapshot(repositories=[repository(status=status)]), state)

    assert changes(unknown) == NOTHING
    assert unknown.after_send.findings == state.findings
    # Remembered: it is not new when it shows up again, and it can still be resolved.
    assert plan(snapshot(seen()), unknown.after_send, day=YESTERDAY).new_findings == frozenset()
    assert plan(snapshot(), unknown.after_send, day=YESTERDAY).resolved == {key(seen())}


@pytest.mark.parametrize("overrides", NOT_ACTIONABLE)
@pytest.mark.parametrize("status", [ScanStatus.OK, ScanStatus.PARTIAL])
def test_finding_still_listed_but_not_actionable_is_no_longer_actionable(overrides, status):
    state = sent(snapshot(seen()))
    data = snapshot(seen(**overrides), repositories=[repository(status=status)])

    result = plan(data, state)

    assert changes(result) == (frozenset(), frozenset(), {key(seen())})
    assert result.after_send.findings == frozenset()


def test_raised_threshold_makes_a_finding_no_longer_actionable():
    state = sent(snapshot(seen()))

    result = plan(snapshot(seen()), state, Severity.CRITICAL)

    assert result.no_longer_actionable == {key(seen())} and not result.resolved


def test_carried_finding_below_a_raised_threshold_cannot_be_verified():
    state = sent(snapshot(seen()))

    result = plan(snapshot(seen(NOT_UPDATED)), state, Severity.CRITICAL)

    assert changes(result) == NOTHING and result.after_send.findings == state.findings


def test_finding_of_a_repository_removed_from_the_run_is_no_longer_actionable():
    state = sent(snapshot(seen(repo="acme/old")))

    result = plan(snapshot(), state)

    assert changes(result) == (frozenset(), frozenset(), {key(seen(repo="acme/old"))})
    assert result.after_send.findings == frozenset()


def failing(name="acme/web", error="git clone: código 128"):
    return repository(name, ScanStatus.FAILED, error=error)


def owner_down(*repositories):
    return snapshot(
        repositories=[
            failing("acme/*", "HTTP 401"),
            *(failing(name, "no se pudo listar") for name in repositories),
        ]
    )


@pytest.mark.parametrize("known", [(), ("acme/web",)])
def test_repository_hidden_behind_a_failed_owner_cannot_be_verified(known):
    state = sent(snapshot(seen()))

    result = plan(owner_down(*known), state)

    assert changes(result) == NOTHING and result.after_send.findings == state.findings


def test_failed_owner_does_not_hide_a_removal_of_another_owner():
    state = sent(snapshot(seen(repo="other/web")))

    assert plan(owner_down(), state).no_longer_actionable == {key(seen(repo="other/web"))}


def test_findings_carried_by_a_failed_owner_are_not_new():
    state = sent(snapshot(seen()))
    down = replace(owner_down("acme/web"), findings=(seen(NOT_UPDATED),))

    result = plan(down, state)

    assert result.new_findings == frozenset() and result.new_failures == {"acme/*"}


def test_failure_absent_from_the_last_email_is_new_only_once():
    broken = snapshot(repositories=[failing()])

    first = plan(broken, sent(snapshot()))

    assert first.new_failures == {"acme/web"}
    assert plan(broken, first.after_send, day=YESTERDAY).new_failures == frozenset()


def test_recovered_repository_is_new_again_only_after_an_email_without_it():
    broken = snapshot(repositories=[failing()])
    state = sent(broken)

    recovered = plan(snapshot(), state)

    assert recovered.after_send.failures == frozenset()
    assert plan(broken, state).new_failures == frozenset()
    assert plan(broken, recovered.after_send, day=YESTERDAY).new_failures == {"acme/web"}


@pytest.mark.parametrize("status", [ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE])
def test_incomplete_repository_is_not_a_failure(status):
    data = snapshot(repositories=[repository(status=status)])

    result = plan(data, sent(snapshot()))

    assert result.new_failures == frozenset() and result.after_send.failures == frozenset()


def test_failed_owner_is_one_failure_not_one_per_repository():
    result = plan(owner_down("acme/web", "acme/api"), sent(snapshot()))

    assert result.new_failures == {"acme/*"}
    assert result.after_send.failures == {"acme/*"}


def test_known_failure_survives_while_its_owner_cannot_be_listed():
    state = sent(snapshot(repositories=[failing("acme/web")]))
    down = plan(owner_down("acme/web"), state)

    assert down.new_failures == {"acme/*"}
    assert down.after_send.failures == {"acme/*", "acme/web"}
    back = plan(snapshot(repositories=[failing("acme/web")]), down.after_send, day=YESTERDAY)
    assert back.new_failures == frozenset()
    assert back.after_send.failures == {"acme/web"}


def test_owner_failure_does_not_hide_the_repository_of_another_owner():
    data = snapshot(repositories=[failing("acme/*"), failing("other/web")])

    assert plan(data, sent(snapshot())).new_failures == {"acme/*", "other/web"}


def test_failing_owner_names_are_compared_without_case():
    state = sent(snapshot(repositories=[failing("Acme/Web")]))

    assert state.failures == {"acme/web"}
    assert not plan(snapshot(repositories=[failing("acme/web")]), state).new_failures
