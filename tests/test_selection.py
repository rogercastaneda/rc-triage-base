from rc_triage.core.config import OwnerConfig
from rc_triage.core.selection import select_repositories
from rc_triage.models import Notice, RepoInfo, RepoRef


def repo(name, owner="acme", archived=False, fork=False):
    return RepoInfo(RepoRef(owner, name), archived=archived, fork=fork)


def select(available, **owner):
    return select_repositories(
        OwnerConfig(name="acme", **owner), available, exclude_archived=True, exclude_forks=True
    )


def names(selection):
    return [job.repo.name for job in selection.jobs]


def test_include_and_exclude_patterns_ignore_case():
    available = [repo("API-web"), repo("api-legacy"), repo("docs")]

    selection = select(available, include=("api-*",), exclude=("*-LEGACY",))

    assert names(selection) == ["API-web"]


def test_repositories_of_other_owners_are_ignored():
    selection = select([repo("shop"), repo("shop", owner="other")])

    assert [str(job.repo) for job in selection.jobs] == ["acme/shop"]


def test_archived_and_forks_are_skipped_with_a_notice():
    selection = select([repo("old", archived=True), repo("copy", fork=True)])

    assert selection.jobs == ()
    assert set(selection.notices) == {
        Notice("acme/old", "omitido: archivado"),
        Notice("acme/copy", "omitido: es un fork"),
    }


def test_explicit_name_that_is_not_reachable_is_missing():
    selection = select([repo("shop")], include=("shop", "typo", "api-*"))

    assert selection.missing == ("typo",)


def test_branch_override_applies_to_its_repository():
    selection = select([repo("shop"), repo("docs")], branches={"Shop": "main"})

    assert {job.repo.name: job.branch for job in selection.jobs} == {"docs": None, "shop": "main"}


def test_branch_override_for_an_unselected_repository_is_reported():
    selection = select([repo("shop")], branches={"shpo": "main"})

    assert [n.repo for n in selection.notices] == ["acme/shpo"]


def test_pattern_that_matches_nothing_is_reported():
    selection = select([repo("shop")], include=("api-*", "sh*"))

    assert [n.repo for n in selection.notices] == ["acme/api-*"]


def test_owner_without_reachable_repositories_does_not_disappear():
    selection = select([])

    assert [n.repo for n in selection.notices] == ["acme/*"]
