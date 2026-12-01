import csv
import json

import pytest
from builders import NOW, finding

from rc_triage import __main__ as cli
from rc_triage import run
from rc_triage.models import RepoInfo, RepoRef, ScannerInfo, ScanResult, ScanStatus, StepError

CONFIG = """
owners:
  - name: acme
    token_env: TOKEN_ACME
    include: [web]
"""
SECRET = "dummy-secret-token"
OUTPUTS = ("findings.json", "findings.csv", "repositories.csv", "report.md", "report.html")


@pytest.fixture
def project(tmp_path):
    (tmp_path / "config.yaml").write_text(CONFIG, encoding="utf-8")
    return tmp_path


def invoke(project):
    return cli.main(
        ["run", "--config", str(project / "config.yaml"), "--output-dir", str(project / "out")]
    )


def fake_scan(monkeypatch, *findings, status=ScanStatus.OK):
    """Replaces every external step: no network, no gh, no git and no trivy."""
    monkeypatch.setenv("TOKEN_ACME", SECRET)
    monkeypatch.setattr(run, "prepare_scanner", lambda _: ScannerInfo("1", "2026-01-15"))
    monkeypatch.setattr(run, "resolve_token", lambda _: SECRET)
    monkeypatch.setattr(
        run,
        "list_repositories",
        lambda _: (RepoInfo(RepoRef("acme", "web"), False, False),),
    )

    def scan_repository(repo, **_):
        if status is ScanStatus.FAILED:
            raise StepError("git clone: código 128")
        return ScanResult(str(repo), status, NOW, "main", findings=findings)

    monkeypatch.setattr(run, "scan_repository", scan_repository)


def dataset(project):
    return json.loads((project / "out" / "findings.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("command", ["run", "notify"])
def test_missing_local_configuration_says_how_to_create_it(
    tmp_path, monkeypatch, capsys, command
):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as stopped:
        cli.main([command])

    assert stopped.value.code == 2
    error = capsys.readouterr().err
    assert "no existe config.yaml" in error
    assert "cp config.example.yaml config.yaml" in error
    assert list(tmp_path.iterdir()) == []


def test_first_run_writes_every_output_as_a_baseline(project, monkeypatch, capsys):
    fake_scan(monkeypatch, finding())

    assert invoke(project) == 0

    assert sorted(p.name for p in (project / "out").iterdir()) == sorted(OUTPUTS)
    document = dataset(project)
    assert document["comparison"]["baseline"] is True
    assert [f["state"] for f in document["findings"]] == ["existing"]
    assert "Línea base" in capsys.readouterr().out


def test_following_runs_compare_with_the_dataset_they_overwrite(project, monkeypatch):
    fake_scan(monkeypatch, finding(vulnerability_id="CVE-1"))
    invoke(project)
    fake_scan(monkeypatch, finding(vulnerability_id="CVE-2"))
    invoke(project)

    document = dataset(project)

    assert [(f["vulnerability_id"], f["state"]) for f in document["findings"]] == [("CVE-2", "new")]
    assert [f["vulnerability_id"] for f in document["resolved"]] == ["CVE-1"]
    assert document["comparison"]["resolved"] == 1


def test_failed_run_keeps_the_findings_in_the_dataset_and_the_csv(project, monkeypatch):
    fake_scan(monkeypatch, finding())
    invoke(project)
    fake_scan(monkeypatch, status=ScanStatus.FAILED)

    assert invoke(project) == 1
    assert invoke(project) == 1

    assert [f["state"] for f in dataset(project)["findings"]] == ["not_updated"]
    with (project / "out" / "findings.csv").open(encoding="utf-8", newline="") as file:
        assert [r["state"] for r in csv.DictReader(file)] == ["not_updated"]
    with (project / "out" / "repositories.csv").open(encoding="utf-8", newline="") as file:
        assert [(r["repo"], r["status"]) for r in csv.DictReader(file)] == [("acme/web", "failed")]


@pytest.mark.parametrize("content", ["{", "{}", '{"findings": []}'])
def test_damaged_dataset_stops_before_scanning_and_is_kept(
    project, monkeypatch, capsys, content
):
    path = project / "out" / "findings.json"
    path.parent.mkdir()
    path.write_text(content, encoding="utf-8")

    def never(*_, **__):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(cli, "run_all", never)

    assert invoke(project) == 2

    assert path.read_text(encoding="utf-8") == content
    assert [p.name for p in path.parent.iterdir()] == ["findings.json"]
    assert str(path) in capsys.readouterr().err


def test_dataset_is_not_replaced_when_a_report_cannot_be_written(project, monkeypatch):
    fake_scan(monkeypatch, finding(vulnerability_id="CVE-1"))
    invoke(project)
    before = (project / "out" / "findings.json").read_bytes()
    (project / "out" / "report.html").unlink()
    (project / "out" / "report.html").mkdir()
    fake_scan(monkeypatch, finding(vulnerability_id="CVE-2"))

    with pytest.raises(OSError):
        invoke(project)

    assert (project / "out" / "findings.json").read_bytes() == before


def test_configured_threshold_reaches_the_reports(project, monkeypatch):
    (project / "config.yaml").write_text(f"severity_min: CRITICAL\n{CONFIG}", encoding="utf-8")
    fake_scan(monkeypatch, finding())

    invoke(project)

    assert "Umbral de severidad: CRITICAL" in (project / "out" / "report.md").read_text("utf-8")
    assert len(dataset(project)["findings"]) == 1


def test_no_output_contains_the_token(project, monkeypatch, capsys):
    fake_scan(monkeypatch, finding())
    invoke(project)
    fake_scan(monkeypatch, status=ScanStatus.FAILED)
    invoke(project)

    written = "".join((project / "out" / name).read_text("utf-8") for name in OUTPUTS)
    printed = capsys.readouterr()

    assert SECRET not in written + printed.out + printed.err
