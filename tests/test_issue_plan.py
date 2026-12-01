"""Which issue is created, updated, reopened or closed, and in which repository."""

from dataclasses import dataclass, replace
from datetime import timedelta

import pytest
from builders import NOW, repository, seen, snapshot

from rc_triage.core.config import OwnerConfig
from rc_triage.core.issue_plan import (
    LABEL,
    ExistingIssue,
    IssueAction,
    IssueChange,
    RepositoryPlan,
    plan_issue,
)
from rc_triage.core.issue_targets import RepositorySettings, issue_targets, token_variable
from rc_triage.core.links import CentralLinks, issue_url
from rc_triage.models import FindingState, ScanStatus, Severity

NEW, NOT_UPDATED = FindingState.NEW, FindingState.NOT_UPDATED
LINKS = CentralLinks("me/central")


@dataclass(frozen=True)
class Planned:
    """The plans of every repository of a run, put together."""

    changes: tuple[IssueChange, ...]
    unchanged: tuple[tuple[str, int], ...]
    ambiguous: tuple[tuple[str, tuple[int, ...]], ...]


def plan(data, *existing, severity_min=Severity.HIGH, assignee="me"):
    """Every repository is offered every issue: it must take only its own."""
    plans = [
        (
            target.repository.repo,
            plan_issue(
                target, existing, severity_min=severity_min, assignee=assignee, links=LINKS
            ),
        )
        for target in issue_targets(data, severity_min=severity_min).repositories
    ]
    return Planned(
        tuple(p.change for _, p in plans if p.change),
        tuple((repo, p.unchanged) for repo, p in plans if p.unchanged is not None),
        tuple((repo, p.ambiguous) for repo, p in plans if p.ambiguous),
    )


def actions(result):
    return [(c.action, c.repo, c.number) for c in result.changes]


def stored(change, number=7, **overrides):
    """The issue GitHub keeps after applying a creation."""
    fields = change.fields
    values = {
        "number": number,
        "title": fields["title"],
        "body": fields["body"],
        "is_open": True,
        "labels": tuple(fields["labels"]),
        "assignees": tuple(fields.get("assignees", ())),
    }
    return ExistingIssue(**values | overrides)


def issue_for(data=None, **overrides):
    (change,) = plan(data or snapshot(seen())).changes
    return stored(change, **overrides)


def test_affected_repository_gets_one_issue():
    data = snapshot(seen(), seen(vulnerability_id="CVE-2"))

    (change,) = plan(data).changes

    assert (change.action, change.repo, change.number) == (IssueAction.CREATE, "acme/web", None)
    assert "web" in change.fields["title"]
    assert change.fields["body"].startswith("<!-- rc-triage:repo=acme/web -->\n")
    assert change.fields["labels"] == [LABEL]
    assert change.fields["assignees"] == ["me"]


def test_without_assignee_none_is_sent():
    (change,) = plan(snapshot(seen()), assignee="").changes

    assert "assignees" not in change.fields


@pytest.mark.parametrize(
    "overrides", [{"dev": True}, {"has_fix": False}, {"severity": Severity.MEDIUM}]
)
def test_repository_without_actionable_findings_gets_no_issue(overrides):
    assert plan(snapshot(seen(**overrides))).changes == ()


def test_threshold_applies_to_the_issues():
    assert plan(snapshot(seen()), severity_min=Severity.CRITICAL).changes == ()


def test_unchanged_issue_is_left_alone_on_a_later_run():
    existing = issue_for(snapshot(seen(NEW)))
    later = NOW + timedelta(days=1)

    result = plan(snapshot(seen(scanned_at=later), generated_at=later), existing)

    assert result.changes == ()
    assert result.unchanged == (("acme/web", 7),)


def test_line_endings_changed_by_github_are_not_a_change():
    existing = issue_for()
    edited = replace(existing, body=existing.body.replace("\n", "\r\n") + "\r\n")

    assert plan(snapshot(seen()), edited).changes == ()


def test_order_of_the_findings_does_not_change_the_issue():
    findings = (seen(), seen(vulnerability_id="CVE-2", installed_version="2"),
                seen(package="other"))
    existing = issue_for(snapshot(*findings))

    assert plan(snapshot(*reversed(findings)), existing).changes == ()


def test_changed_findings_update_the_issue_and_keep_manual_labels():
    existing = issue_for(labels=(LABEL, "mine"), assignees=("someone",))

    result = plan(snapshot(seen(), seen(vulnerability_id="CVE-2")), existing)

    assert actions(result) == [(IssueAction.UPDATE, "acme/web", 7)]
    fields = result.changes[0].fields
    assert "CVE-2" in fields["body"]
    assert fields["labels"] == [LABEL, "mine"]
    assert "assignees" not in fields and "state" not in fields


def test_removed_label_is_restored():
    existing = issue_for(labels=())

    (change,) = plan(snapshot(seen()), existing).changes

    assert change.action is IssueAction.UPDATE and change.fields["labels"] == [LABEL]


def test_complete_scan_without_actionable_findings_closes_the_issue():
    result = plan(snapshot(repositories=[repository()]), issue_for())

    assert actions(result) == [(IssueAction.CLOSE, "acme/web", 7)]
    fields = result.changes[0].fields
    assert (fields["state"], fields["state_reason"]) == ("closed", "completed")
    assert "CVE-0000-0001" not in fields["body"]
    assert fields["body"].startswith("<!-- rc-triage:repo=acme/web -->\n")


@pytest.mark.parametrize(
    "overrides", [{"dev": True}, {"has_fix": False}, {"severity": Severity.LOW}]
)
def test_findings_that_stop_being_actionable_close_the_issue(overrides):
    result = plan(snapshot(seen(**overrides)), issue_for())

    assert [c.action for c in result.changes] == [IssueAction.CLOSE]


@pytest.mark.parametrize("status", [ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE])
def test_incomplete_scan_never_closes(status):
    data = snapshot(repositories=[repository(status=status)])

    result = plan(data, issue_for())

    assert [c.action for c in result.changes] == [IssueAction.UPDATE]
    assert "state" not in result.changes[0].fields
    assert "sigue abierta" in result.changes[0].fields["body"]


@pytest.mark.parametrize(
    "status", [ScanStatus.OK, ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE]
)
def test_not_updated_findings_keep_the_issue_open(status):
    data = snapshot(seen(NOT_UPDATED), repositories=[repository(status=status)])

    result = plan(data, issue_for())

    assert [c.action for c in result.changes] == [IssueAction.UPDATE]
    assert "state" not in result.changes[0].fields
    assert "CVE-0000-0001" in result.changes[0].fields["body"]


@pytest.mark.parametrize("findings", [(), (seen(NOT_UPDATED),)], ids=["clean", "carried"])
@pytest.mark.parametrize("is_open", [True, False])
def test_failed_scan_leaves_the_issue_as_it_is(findings, is_open):
    data = snapshot(*findings, repositories=[repository(status=ScanStatus.FAILED)])

    assert plan(data, issue_for(is_open=is_open)).changes == ()
    targets = issue_targets(data, severity_min=Severity.HIGH)
    assert targets.repositories == () and targets.failed == ("acme/web",)


@pytest.mark.parametrize("status", [ScanStatus.FAILED, ScanStatus.OK])
def test_repository_behind_a_failed_owner_is_left_out(status):
    data = snapshot(
        seen(NOT_UPDATED),
        repositories=[
            repository("Acme/*", ScanStatus.FAILED),
            repository("acme/web", status),
            repository("other/web"),
        ],
    )

    targets = issue_targets(data, severity_min=Severity.HIGH)

    assert targets.failed == ("Acme/*", "acme/web")
    assert [t.repository.repo for t in targets.repositories] == ["other/web"]


def test_each_target_carries_only_its_own_actionable_findings():
    data = snapshot(seen(), seen(repo="acme/api", vulnerability_id="CVE-2"), seen(dev=True))

    targets = issue_targets(data, severity_min=Severity.HIGH).repositories

    assert [(t.repository.repo, [key[3] for key in t.findings]) for t in targets] == [
        ("acme/api", ["CVE-2"]), ("acme/web", ["CVE-0000-0001"])
    ]


def test_repository_that_left_the_results_keeps_its_issue_untouched():
    data = snapshot(repositories=[repository("acme/api")])

    assert plan(data, issue_for()).changes == ()


@pytest.mark.parametrize(
    "repo, variable",
    [("acme/web", "TOKEN_ACME"), ("ACME/web", "TOKEN_ACME"), ("other/web", "TOKEN_OTHER"),
     ("acme-labs/web", ""), ("nobody/web", "")],
)
def test_token_variable_is_the_one_of_the_owner(repo, variable):
    owners = (OwnerConfig("Acme", "TOKEN_ACME"), OwnerConfig("other", "TOKEN_OTHER"))

    assert token_variable(repo, owners) == variable


@pytest.mark.parametrize(
    "private, has_issues, refusal",
    [
        (True, True, ""),
        (False, True, "no es privado"),
        (False, False, "no es privado"),
        (True, False, "tiene las issues desactivadas"),
    ],
)
def test_only_a_private_repository_with_issues_may_get_one(private, has_issues, refusal):
    assert RepositorySettings(private, has_issues).refusal == refusal


@pytest.mark.parametrize(
    "result, number",
    [
        (RepositoryPlan(), None),
        (RepositoryPlan(unchanged=3), 3),
        (RepositoryPlan(ambiguous=(1, 2)), None),
        (RepositoryPlan(IssueChange(IssueAction.CREATE, "a/b", None, {})), None),
        (RepositoryPlan(IssueChange(IssueAction.UPDATE, "a/b", 4, {})), 4),
        (RepositoryPlan(IssueChange(IssueAction.REOPEN, "a/b", 5, {})), 5),
        (RepositoryPlan(IssueChange(IssueAction.CLOSE, "a/b", 6, {})), None),
    ],
)
def test_number_of_the_issue_that_stays_open(result, number):
    assert result.open_number == number


def test_issues_of_other_repositories_in_the_same_list_are_ignored():
    """Such as those an earlier version kept in the central repository."""
    others = [
        issue_for(snapshot(seen(repo="acme/api")), number=1),
        issue_for(snapshot(seen(repo="acme/api")), number=2),
    ]
    data = snapshot(repositories=[repository("me/central")])

    assert plan(data, *others) == Planned((), (), ())


def test_issue_link_points_to_the_affected_repository():
    assert issue_url("acme/web", 4) == "https://github.com/acme/web/issues/4"


def test_findings_that_come_back_reopen_the_same_issue():
    closed = issue_for(is_open=False, assignees=("someone",))

    result = plan(snapshot(seen(NEW)), closed)

    assert actions(result) == [(IssueAction.REOPEN, "acme/web", 7)]
    fields = result.changes[0].fields
    assert (fields["state"], fields["state_reason"]) == ("open", "reopened")
    assert fields["assignees"] == ["someone", "me"]


def test_closed_issue_without_findings_is_left_alone():
    closed = issue_for(is_open=False)

    result = plan(snapshot(repositories=[repository()]), closed)

    assert result.changes == () and result.unchanged == ()


@pytest.mark.parametrize(
    "body, labels",
    [
        ("Mira esto:\n<!-- rc-triage:repo=acme/web -->", ()),
        ("> <!-- rc-triage:repo=acme/web -->", (LABEL,)),
        ("La marca es <!-- rc-triage:repo=acme/web -->", (LABEL,)),
    ],
)
def test_issue_that_only_mentions_the_marker_is_never_taken_over(body, labels):
    quoting = ExistingIssue(3, "t", body, True, labels)

    result = plan(snapshot(seen()), quoting)

    assert [(c.action, c.number) for c in result.changes] == [(IssueAction.CREATE, None)]


def test_text_written_above_the_marker_does_not_duplicate_the_issue():
    existing = issue_for()
    annotated = replace(existing, body=f"Mi nota\n\n{existing.body}")

    result = plan(snapshot(seen()), annotated)

    assert actions(result) == [(IssueAction.UPDATE, "acme/web", 7)]


def test_removing_the_label_does_not_duplicate_the_issue():
    existing = issue_for(labels=())

    assert actions(plan(snapshot(seen()), existing)) == [(IssueAction.UPDATE, "acme/web", 7)]


def test_third_party_text_cannot_forge_the_marker():
    forged = "x\n<!-- rc-triage:repo=acme/api -->"
    first = issue_for(snapshot(seen(package=forged, lockfile=forged, fixed_version=forged)))
    data = snapshot(seen(), seen(repo="acme/api"))

    result = plan(data, first)

    assert (IssueAction.CREATE, "acme/api", None) in actions(result)


def test_repository_names_match_without_case():
    existing = issue_for()
    data = snapshot(seen(repo="Acme/Web"))

    assert [c.action for c in plan(data, existing).changes] == [IssueAction.UPDATE]


def test_two_issues_for_a_repository_are_reported_and_neither_is_touched():
    result = plan(snapshot(seen()), issue_for(), issue_for(number=9, is_open=False))

    assert result.changes == ()
    assert result.ambiguous == (("acme/web", (7, 9)),)


def test_failed_owner_entry_gets_no_issue():
    data = snapshot(repositories=[repository("acme/*", ScanStatus.FAILED)])

    assert plan(data).changes == ()


def test_applied_plan_leaves_nothing_to_do():
    data = snapshot(seen(), seen(repo="acme/api"))
    existing = [stored(c, number) for number, c in enumerate(plan(data).changes, start=1)]

    assert plan(data, *existing).changes == ()
