import json

import pytest
from builders import finding
from fakes import fake_scanners

from rc_triage import __main__ as cli
from rc_triage import ci, run
from rc_triage.adapters import github
from rc_triage.core.github_api import is_private
from rc_triage.core.job import (
    annotation,
    can_publish,
    failed_warning,
    incomplete_warning,
    scan_summary,
)
from rc_triage.models import RepoRef, ScanStatus, StepError

SECRET = "dummy-secret-token"


@pytest.fixture
def job(tmp_path, monkeypatch):
    (tmp_path / "config.yaml").write_text(
        "owners:\n  - name: acme\n    token_env: TOKEN_ACME\n    include: [web]\n", "utf-8"
    )
    monkeypatch.setenv("TOKEN_ACME", SECRET)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    fake_scanners(monkeypatch, finding())
    return Job(tmp_path)


class Job:
    def __init__(self, root):
        self.root = root

    def scan(self):
        paths = ["--config", str(self.root / "config.yaml")]
        return ci.main(["scan", *paths, "--output-dir", str(self.root / "out")])

    def repository_step(self, command):
        return ci.main(
            [command, "--repository", "acme/central", "--workdir", str(self.root / "reports"),
             "--output-dir", str(self.root / "out")]
        )

    def read(self, name):
        path = self.root / name
        return path.read_text("utf-8") if path.exists() else ""


@pytest.mark.parametrize("code, expected", [(0, True), (1, True), (2, False), (3, False),
                                            (137, False), (-9, False)])
def test_only_a_finished_run_can_be_published(code, expected):
    assert can_publish(code) is expected


def test_complete_scan_is_publishable(job, capsys):
    assert job.scan() == 0

    assert job.read("output") == "publish=true\n"
    assert "Línea base" in job.read("summary")
    assert "::warning" not in capsys.readouterr().out


def test_failed_repository_is_published_and_leaves_the_run_green(job, monkeypatch, capsys):
    fake_scanners(monkeypatch, status=ScanStatus.FAILED)

    assert job.scan() == 0

    assert job.read("output") == "publish=true\n"
    summary = job.read("summary")
    assert "Repositorios fallidos" in summary and "git clone: código 128" in summary
    assert "Código de salida: 1." in summary and "la ejecución continúa" in summary
    warnings = [x for x in capsys.readouterr().out.splitlines() if x.startswith("::warning")]
    assert len(warnings) == 1
    assert warnings[0].startswith("::warning title=Repositorios fallidos::")
    assert "acme/web" in warnings[0]


def test_exit_code_of_run_does_not_change_when_a_repository_fails(job, monkeypatch):
    fake_scanners(monkeypatch, status=ScanStatus.FAILED)
    paths = ["--config", str(job.root / "config.yaml"), "--output-dir", str(job.root / "out")]

    assert cli.main(["run", "--unattended", *paths]) == 1


def test_failed_warning_stays_on_one_line_and_is_empty_without_failures():
    failed = {"repositories": [{"repo": "acme/a\n::error::x", "status": "failed"}]}

    assert failed_warning(failed).count("\n") == 0
    assert failed_warning({"repositories": [{"repo": "acme/web", "status": "ok"}]}) == ""


@pytest.mark.parametrize(
    "status, label", [(ScanStatus.PARTIAL, "parcial"), (ScanStatus.NO_COVERAGE, "sin cobertura")]
)
def test_incomplete_repository_warns_without_failing(job, monkeypatch, capsys, status, label):
    fake_scanners(monkeypatch, status=status, uncovered=("api/package.json",))

    assert job.scan() == 0

    assert job.read("output") == "publish=true\n"
    summary = job.read("summary")
    assert "Advertencia: repositorios sin análisis completo" in summary
    assert f"| acme/web | {label} | api/package.json |" in summary
    warnings = [x for x in capsys.readouterr().out.splitlines() if x.startswith("::warning")]
    assert len(warnings) == 1 and f"acme/web ({label})" in warnings[0]


def assert_nothing_to_publish(job):
    assert job.read("output") == "publish=false\n"
    assert "No se publicó nada" in job.read("summary")


def test_invalid_configuration_publishes_nothing(job):
    (job.root / "config.yaml").write_text("owners: []\n", "utf-8")

    assert job.scan() == 2
    assert_nothing_to_publish(job)


def test_damaged_previous_dataset_publishes_nothing(job):
    (job.root / "out").mkdir()
    (job.root / "out" / "findings.json").write_text("{", "utf-8")

    assert job.scan() == 2
    assert_nothing_to_publish(job)


def test_scanner_that_cannot_start_publishes_nothing(job, monkeypatch):
    def broken(_):
        raise StepError("trivy (base de datos): código 1")

    monkeypatch.setattr(run, "prepare_scanner", broken)

    assert job.scan() == 2
    assert_nothing_to_publish(job)


def test_crash_while_writing_the_results_publishes_nothing(job, monkeypatch):
    def broken(*_, **__):
        raise OSError("disk full")

    monkeypatch.setattr(cli, "write_outputs", broken)

    assert job.scan() == 3
    assert_nothing_to_publish(job)


def test_scan_step_shows_no_token(job, monkeypatch, capsys):
    fake_scanners(monkeypatch, status=ScanStatus.FAILED)

    job.scan()

    printed = capsys.readouterr()
    assert SECRET not in printed.out + printed.err + job.read("summary") + job.read("output")


def test_third_party_text_cannot_add_workflow_commands_or_table_cells():
    document = {
        "summary": {"repositories": 1, "statuses": dict.fromkeys(ScanStatus, 0),
                    "findings": 0, "production_findings": 0},
        "comparison": {"baseline": True},
        "repositories": [
            {"repo": "acme/web", "status": "partial", "error": "",
             "uncovered_manifests": ["a|b\n::error::x/package.json"]}
        ],
    }

    summary = scan_summary(0, document)

    assert "a\\|b ::error::x/package.json |" in summary
    assert "\n::error" not in summary
    assert incomplete_warning(document).count("\n") == 0
    assert annotation("warning", "T", "100%\r\n::error::x") == (
        "::warning title=T::100%25  ::error::x"
    )


@pytest.mark.parametrize(
    "payload, expected",
    [
        ({"private": True, "visibility": "private"}, True),
        ({"private": True}, True),
        ({"private": True, "visibility": "internal"}, False),
        ({"private": False, "visibility": "public"}, False),
        ({"private": "true"}, False),
        ({}, False),
    ],
)
def test_only_an_explicit_private_repository_counts(payload, expected):
    assert is_private(payload) is expected


def test_privacy_is_asked_to_the_api_for_that_repository(monkeypatch):
    asked = []

    def get(url, token):
        asked.append((url, token))
        return {"private": True}, ""

    monkeypatch.setattr(github, "_get", get)

    assert github.is_private_repository(RepoRef("acme", "central"), SECRET)
    assert asked == [("https://api.github.com/repos/acme/central", SECRET)]


def forbid_git(monkeypatch):
    def never(*_, **__):
        raise AssertionError("the reports branch must not be touched")

    monkeypatch.setattr(ci, "fetch_previous", never)
    monkeypatch.setattr(ci, "publish_reports", never)


@pytest.mark.parametrize("command", ["fetch", "publish"])
def test_repository_that_is_not_private_stops_the_step(job, monkeypatch, capsys, command):
    forbid_git(monkeypatch)
    monkeypatch.setenv("REPORTS_TOKEN", SECRET)
    monkeypatch.setattr(ci, "is_private_repository", lambda *_: False)

    assert job.repository_step(command) == 1

    assert "no es privado" in job.read("summary")
    printed = capsys.readouterr().out
    assert printed.startswith("::error ") and SECRET not in printed + job.read("summary")


@pytest.mark.parametrize("command", ["fetch", "publish"])
def test_visibility_that_cannot_be_checked_stops_the_step(job, monkeypatch, command):
    forbid_git(monkeypatch)
    monkeypatch.setenv("REPORTS_TOKEN", SECRET)

    def unavailable(*_):
        raise StepError("API de GitHub: HTTP 500")

    monkeypatch.setattr(ci, "is_private_repository", unavailable)

    assert job.repository_step(command) == 1


@pytest.mark.parametrize("command", ["fetch", "publish"])
def test_repository_steps_need_their_own_token(job, monkeypatch, command):
    forbid_git(monkeypatch)
    monkeypatch.delenv("REPORTS_TOKEN", raising=False)
    monkeypatch.setattr(ci, "is_private_repository", lambda *_: True)

    assert job.repository_step(command) == 1

    assert "REPORTS\\_TOKEN" in job.read("summary")  # Escaped for Markdown.


def test_reports_remote_carries_no_credentials():
    assert ci._remote_url(RepoRef("acme", "central")) == "https://github.com/acme/central.git"


def test_summary_counts_match_the_dataset(job):
    job.scan()
    document = json.loads(job.read("out/findings.json"))

    summary = scan_summary(0, document)

    assert "Repositorios: 1 (ok: 1, parcial: 0, sin cobertura: 0, falló: 0)" in summary
    assert "Hallazgos: 1 (de producción: 1)" in summary
