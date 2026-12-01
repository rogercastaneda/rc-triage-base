import pytest
from builders import BEFORE, finding, old, previous, result

from rc_triage.core.compare import compare
from rc_triage.models import FindingState, RemovedRepository, ScanStatus, Severity

NEW = FindingState.NEW
EXISTING = FindingState.EXISTING
NOT_UPDATED = FindingState.NOT_UPDATED
INCOMPLETE = [ScanStatus.FAILED, ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE]


def states(comparison):
    return [(t.finding.repo, t.finding.vulnerability_id, t.state) for t in comparison.findings]


def next_run(comparison, results):
    """Compares a run against the dataset left by the one before it."""
    stored = previous(
        *(t.finding for t in comparison.findings),
        repositories=tuple(r.repo for r in comparison.results),
    )
    return compare(results, stored)


def test_without_previous_dataset_nothing_is_new():
    comparison = compare([result(findings=[finding()])], None)

    assert states(comparison) == [("acme/web", "CVE-0000-0001", EXISTING)]
    assert comparison.previous_generated_at is None
    assert (comparison.resolved, comparison.removed) == ((), ())


def test_findings_are_new_existing_or_resolved():
    stays = {"vulnerability_id": "CVE-0000-0001"}
    gone = {"vulnerability_id": "CVE-0000-0002"}
    appears = {"vulnerability_id": "CVE-0000-0003"}

    comparison = compare(
        [result(findings=[finding(**stays), finding(**appears)])],
        previous(old(**stays), old(**gone)),
    )

    assert states(comparison) == [
        ("acme/web", "CVE-0000-0001", EXISTING),
        ("acme/web", "CVE-0000-0003", NEW),
    ]
    assert comparison.resolved == (old(**gone),)
    assert comparison.previous_generated_at == BEFORE


def test_upgrading_to_a_still_vulnerable_version_is_neither_new_nor_resolved():
    comparison = compare(
        [result(findings=[finding(installed_version="1.0.5", severity=Severity.CRITICAL)])],
        previous(old(installed_version="1.0.0")),
    )

    assert [t.state for t in comparison.findings] == [EXISTING]
    assert comparison.findings[0].finding.installed_version == "1.0.5"
    assert comparison.resolved == ()


@pytest.mark.parametrize(
    "change",
    [{"lockfile": "web/package-lock.json"}, {"package": "right-pad"},
     {"vulnerability_id": "CVE-0000-0009"}],
)
def test_lockfile_package_and_vulnerability_are_part_of_the_identity(change):
    comparison = compare([result(findings=[finding(**change)])], previous(old()))

    assert [t.state for t in comparison.findings] == [NEW]
    assert comparison.resolved == (old(),)


def test_repository_name_is_matched_without_case():
    comparison = compare(
        [result("Acme/Web", findings=[finding("Acme/Web")])], previous(old("acme/web"))
    )

    assert [t.state for t in comparison.findings] == [EXISTING]
    assert (comparison.resolved, comparison.removed) == ((), ())


def test_one_version_left_of_several_keeps_the_identity_open():
    comparison = compare(
        [result(findings=[finding(installed_version="2.0.0")])],
        previous(old(installed_version="1.0.0"), old(installed_version="2.0.0", dev=True)),
    )

    assert [t.state for t in comparison.findings] == [EXISTING]
    assert comparison.resolved == ()


def test_every_row_of_an_identity_is_carried_or_resolved():
    rows = (old(installed_version="1.0.0"), old(installed_version="2.0.0", dev=True))

    failed = compare([result(status=ScanStatus.FAILED)], previous(*rows))
    scanned = compare([result()], previous(*rows))

    assert [(t.finding, t.state) for t in failed.findings] == [(r, NOT_UPDATED) for r in rows]
    assert scanned.resolved == rows


@pytest.mark.parametrize("status", INCOMPLETE)
def test_absent_finding_of_an_incomplete_repository_is_not_resolved(status):
    comparison = compare([result(status=status)], previous(old()))

    assert [(t.finding, t.state) for t in comparison.findings] == [(old(), NOT_UPDATED)]
    assert comparison.resolved == ()


def test_partial_repository_still_reports_what_it_did_find():
    kept = {"vulnerability_id": "CVE-0000-0001"}
    unseen = {"vulnerability_id": "CVE-0000-0002"}
    added = {"vulnerability_id": "CVE-0000-0003"}

    comparison = compare(
        [result(status=ScanStatus.PARTIAL, findings=[finding(**kept), finding(**added)])],
        previous(old(**kept), old(**unseen)),
    )

    assert states(comparison) == [
        ("acme/web", "CVE-0000-0001", EXISTING),
        ("acme/web", "CVE-0000-0002", NOT_UPDATED),
        ("acme/web", "CVE-0000-0003", NEW),
    ]


def test_finding_survives_several_failed_runs_and_is_not_new_when_it_comes_back():
    failing = [result(status=ScanStatus.FAILED)]
    first = compare(failing, previous(old()))
    second = next_run(first, failing)
    third = next_run(second, failing)

    assert [(t.finding, t.state) for t in third.findings] == [(old(), NOT_UPDATED)]
    recovered = next_run(third, [result(findings=[finding()])])
    assert [(t.finding, t.state) for t in recovered.findings] == [(finding(), EXISTING)]


def test_carried_finding_is_resolved_once_a_complete_scan_no_longer_sees_it():
    carried = compare([result(status=ScanStatus.FAILED)], previous(old()))

    recovered = next_run(carried, [result()])

    assert recovered.findings == ()
    assert recovered.resolved == (old(),)


def test_resolved_finding_that_reappears_is_new():
    solved = compare([result()], previous(old()))

    again = next_run(solved, [result(findings=[finding()])])

    assert [t.state for t in again.findings] == [NEW]


def test_failed_literal_repository_with_other_case_keeps_its_findings():
    comparison = compare(
        [result("acme/WEB", status=ScanStatus.FAILED)], previous(old("Acme/web"))
    )

    assert [t.state for t in comparison.findings] == [NOT_UPDATED]
    assert (comparison.resolved, comparison.removed) == ((), ())


def test_unlisted_owner_keeps_its_findings_and_shows_every_known_repository():
    stored = previous(
        old("Acme/web"),
        repositories=("Acme/clean", "Acme/web", "other/api"),
    )
    failure = result("acme/*", status=ScanStatus.FAILED, error="API de GitHub: HTTP 401")

    comparison = compare([failure, result("other/api")], stored)

    assert [(t.finding.repo, t.state) for t in comparison.findings] == [("Acme/web", NOT_UPDATED)]
    assert comparison.resolved == ()
    assert comparison.removed == ()
    listed = {r.repo: (r.status, "HTTP 401" in r.error) for r in comparison.results}
    assert listed == {
        "acme/*": (ScanStatus.FAILED, True),
        "Acme/clean": (ScanStatus.FAILED, True),
        "Acme/web": (ScanStatus.FAILED, True),
        "other/api": (ScanStatus.OK, False),
    }


def test_unlisted_owner_stays_known_over_several_runs():
    failure = [result("acme/*", status=ScanStatus.FAILED)]
    stored = previous(old(), repositories=("acme/clean", "acme/web"))

    second = next_run(compare(failure, stored), failure)

    assert sorted(r.repo for r in second.results) == ["acme/*", "acme/clean", "acme/web"]
    assert [t.state for t in second.findings] == [NOT_UPDATED]
    recovered = next_run(second, [result("acme/clean"), result()])
    assert recovered.resolved == (old(),)
    assert recovered.removed == ()


def test_unlisted_owner_does_not_protect_an_owner_with_a_similar_name():
    comparison = compare(
        [result("acme/*", status=ScanStatus.FAILED), result("acme-labs/web")],
        previous(old("acme-labs/web")),
    )

    assert comparison.resolved == (old("acme-labs/web"),)


@pytest.mark.parametrize("status", [ScanStatus.OK, ScanStatus.PARTIAL])
def test_absent_finding_is_not_resolved_on_another_branch(status):
    comparison = compare([result(status=status, branch="develop")], previous(old()))

    assert [t.state for t in comparison.findings] == [NOT_UPDATED]
    assert comparison.resolved == ()


def test_branch_change_never_resolves_until_that_branch_is_scanned_again():
    develop = [result(branch="develop")]
    first = compare(develop, previous(old()))
    second = next_run(first, develop)

    assert [(t.finding, t.state) for t in second.findings] == [(old(), NOT_UPDATED)]
    assert second.resolved == ()
    back = next_run(second, [result()])
    assert back.resolved == (old(),)


def test_branch_change_with_the_same_vulnerability_replaces_the_old_row():
    on_develop = finding(branch="develop")

    comparison = compare(
        [result(branch="develop", findings=[on_develop])], previous(old())
    )

    assert [(t.finding, t.state) for t in comparison.findings] == [(on_develop, EXISTING)]
    assert comparison.resolved == ()


def test_removed_or_filtered_repository_is_neither_resolved_nor_carried():
    stored = previous(
        old("acme/gone"),
        old("acme/gone", vulnerability_id="CVE-0000-0002"),
        repositories=("acme/*", "acme/empty", "acme/gone", "acme/web"),
    )

    comparison = compare([result()], stored)

    assert (comparison.findings, comparison.resolved) == ((), ())
    assert comparison.removed == (
        RemovedRepository("acme/empty", 0),
        RemovedRepository("acme/gone", 2),
    )


def test_repository_seen_for_the_first_time_has_its_findings_marked_new():
    comparison = compare(
        [result(), result("acme/fresh", findings=[finding("acme/fresh")])],
        previous(repositories=("acme/web",)),
    )

    assert [t.state for t in comparison.findings] == [NEW]


def test_carried_and_current_findings_share_the_actionable_order():
    carried = old("acme/api", severity=Severity.CRITICAL)
    current = finding(severity=Severity.LOW)
    development = finding(dev=True, vulnerability_id="CVE-0000-0002")

    comparison = compare(
        [
            result("acme/api", status=ScanStatus.FAILED),
            result(findings=[development, current]),
        ],
        previous(carried),
    )

    assert [t.finding for t in comparison.findings] == [carried, current, development]
