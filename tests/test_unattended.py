import json
import subprocess

import pytest
from builders import NOW, finding
from fakes import fake_scanners

from rc_triage import __main__ as cli
from rc_triage import run
from rc_triage.core.config import Config, OwnerConfig
from rc_triage.core.github_api import usable_token
from rc_triage.models import RepoInfo, RepoRef, ScanResult, ScanStatus

SECRET = "dummy-secret-token"
CONFIG = Config(
    owners=(
        OwnerConfig("acme", token_env="TOKEN_ACME"),
        OwnerConfig("empty", token_env="TOKEN_EMPTY"),
        OwnerConfig("pending", token_env="TOKEN_PENDING"),
        OwnerConfig("unset", token_env="TOKEN_UNSET"),
    )
)


@pytest.fixture
def environment(monkeypatch):
    monkeypatch.setenv("TOKEN_ACME", SECRET)
    monkeypatch.setenv("TOKEN_EMPTY", "  ")
    monkeypatch.setenv("TOKEN_PENDING", "PENDIENTE\n")
    monkeypatch.delenv("TOKEN_UNSET", raising=False)


@pytest.fixture
def listed(monkeypatch):
    """The tokens that reached the API."""
    tokens = []

    def list_repositories(token):
        tokens.append(token)
        return (RepoInfo(RepoRef("acme", "web"), False, False),)

    monkeypatch.setattr(run, "prepare_scanner", lambda _: None)
    monkeypatch.setattr(run, "list_repositories", list_repositories)
    monkeypatch.setattr(
        run, "scan_repository", lambda repo, **_: ScanResult(str(repo), ScanStatus.OK, NOW)
    )
    return tokens


def run_all(**options):
    return run.run_all(CONFIG, scanned_at=NOW, on_result=lambda *_: None, **options)


@pytest.mark.parametrize("value", ["", "   ", "PENDIENTE", " pendiente ", "Pendiente\n"])
def test_empty_and_placeholder_values_are_not_tokens(value):
    assert usable_token(value) == ""


def test_any_other_value_is_used_without_surrounding_spaces():
    assert usable_token(f" {SECRET}\n") == SECRET


def test_unattended_never_asks_gh_and_the_owners_with_a_token_still_run(
    monkeypatch, environment, listed
):
    def no_subprocess(*_, **__):
        raise AssertionError("gh must not be called")

    monkeypatch.setattr(subprocess, "run", no_subprocess)

    results = {r.repo: r for r in run_all(unattended=True).results}

    assert {repo: r.status for repo, r in results.items()} == {
        "acme/web": ScanStatus.OK,
        "empty/*": ScanStatus.FAILED,
        "pending/*": ScanStatus.FAILED,
        "unset/*": ScanStatus.FAILED,
    }
    assert listed == [SECRET]
    for owner, variable in (("empty", "EMPTY"), ("pending", "PENDING"), ("unset", "UNSET")):
        assert f"TOKEN_{variable}" in results[f"{owner}/*"].error
        assert "PENDIENTE" not in results[f"{owner}/*"].error


def test_local_run_still_falls_back_to_the_gh_session(monkeypatch, environment, listed):
    asked = []

    def gh(command, **_):
        asked.append(command[:3])
        return subprocess.CompletedProcess(command, 0, stdout="from-gh\n", stderr="")

    monkeypatch.setattr(subprocess, "run", gh)

    run_all()

    # The placeholder is passed through as before: only unattended mode interprets it.
    assert asked == [["gh", "auth", "token"]] * 2
    assert sorted(listed) == sorted([SECRET, "from-gh", "PENDIENTE"])


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "config.yaml").write_text(
        "owners:\n  - name: acme\n    token_env: TOKEN_ACME\n    include: [web]\n", "utf-8"
    )
    monkeypatch.setenv("TOKEN_ACME", SECRET)
    fake_scanners(monkeypatch, finding())

    def invoke(*options):
        paths = ["--config", str(tmp_path / "config.yaml"), "--output-dir", str(tmp_path / "out")]
        return cli.main(["run", *paths, *options])

    invoke.dataset = tmp_path / "out" / "findings.json"
    return invoke


def test_command_line_flag_keeps_the_history_of_an_owner_without_token(
    monkeypatch, project, capsys
):
    assert project("--unattended") == 0
    monkeypatch.setenv("TOKEN_ACME", "PENDIENTE")

    assert project("--unattended") == 1

    document = json.loads(project.dataset.read_text("utf-8"))
    assert [f["state"] for f in document["findings"]] == ["not_updated"]
    assert "TOKEN_ACME" in capsys.readouterr().out


def test_unexpected_error_in_unattended_mode_does_not_exit_like_a_failed_repository(
    monkeypatch, project, capsys
):
    def broken(*_, **__):
        raise OSError("disk full")

    monkeypatch.setattr(cli, "write_outputs", broken)

    assert project("--unattended") == 3
    assert "disk full" in capsys.readouterr().err
    with pytest.raises(OSError):
        project()
