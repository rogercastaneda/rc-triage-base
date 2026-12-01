from datetime import UTC, datetime

import pytest

from rc_triage import run
from rc_triage.core.config import Config, OwnerConfig
from rc_triage.core.environment import scanner_environment
from rc_triage.core.workflow_config import TOKEN_SLOTS
from rc_triage.models import RepoInfo, RepoRef, ScannerInfo, ScanResult, ScanStatus, StepError

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
CONFIG = Config(
    owners=(
        OwnerConfig("acme", token_env="TOKEN_ACME", include=("ok", "broken", "ghost")),
        OwnerConfig("expired", token_env="TOKEN_EXPIRED"),
    )
)


@pytest.fixture
def outcome(monkeypatch):
    def list_repositories(token):
        if token == "TOKEN_EXPIRED":
            raise StepError("API de GitHub: token inválido o vencido (HTTP 401)")
        return tuple(RepoInfo(RepoRef("acme", n), False, False) for n in ("ok", "broken"))

    def scan_repository(repo, **_):
        if repo.name == "broken":
            raise KeyError("Target")
        return ScanResult(str(repo), ScanStatus.OK, NOW)

    monkeypatch.setattr(run, "prepare_scanner", lambda _: ScannerInfo("1", "2"))
    monkeypatch.setattr(run, "resolve_token", lambda env: env)
    monkeypatch.setattr(run, "list_repositories", list_repositories)
    monkeypatch.setattr(run, "scan_repository", scan_repository)
    return run.run_all(CONFIG, scanned_at=NOW, on_result=lambda *_: None)


def test_every_failure_is_recorded_and_the_rest_still_runs(outcome):
    statuses = {r.repo: r.status for r in outcome.results}

    assert statuses == {
        "acme/ok": ScanStatus.OK,
        "acme/broken": ScanStatus.FAILED,
        "acme/ghost": ScanStatus.FAILED,
        "expired/*": ScanStatus.FAILED,
    }


def test_trivy_never_receives_any_configured_token():
    hidden = run.hidden_variables([o.token_env for o in CONFIG.owners])

    assert {"TOKEN_ACME", "TOKEN_EXPIRED", "GITHUB_TOKEN", "GH_TOKEN"} <= hidden


def test_trivy_receives_no_slot_of_the_workflow_even_if_no_owner_uses_it():
    environment = dict.fromkeys(TOKEN_SLOTS, "dummy-token") | {"PATH": "/bin"}

    kept = scanner_environment(environment, run.hidden_variables([]))

    assert kept == {"PATH": "/bin"}
