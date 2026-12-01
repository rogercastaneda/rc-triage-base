import json
from datetime import UTC, datetime

import pytest

from rc_triage import scan
from rc_triage.adapters.git import Checkout
from rc_triage.core.render import to_text
from rc_triage.core.serialize import to_document
from rc_triage.models import RepoRef, ScannerInfo, ScanStatus, StepError

SCANNED_AT = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
REPO = RepoRef("acme", "shop")
REPORT = {
    "Results": [
        {
            "Target": "uv.lock",
            "Class": "lang-pkgs",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-0000-0001", "PkgName": "x", "Severity": "HIGH"}
            ],
        }
    ]
}


def run_scan(monkeypatch, *, report=None, files=(), clone_error=None, branch=None, head="main"):
    def clone(url, destination, **_):
        if clone_error:
            raise StepError(clone_error)
        return Checkout(head, "a" * 40, tuple(files))

    monkeypatch.setattr(scan, "shallow_clone", clone)
    monkeypatch.setattr(scan, "scan_filesystem", lambda *_, **__: report)
    return scan.scan_repository(
        REPO,
        branch=branch,
        token="",
        hidden_env=(),
        scanner=ScannerInfo("0.0.0", ""),
        scanned_at=SCANNED_AT,
    )


def test_failed_step_is_reported_as_failed(monkeypatch):
    result = run_scan(monkeypatch, clone_error="git clone: código 128")

    assert (result.status, result.error) == (ScanStatus.FAILED, "git clone: código 128")


def test_repository_without_lockfiles_is_not_reported_as_clean(monkeypatch):
    result = run_scan(monkeypatch, report={}, files=["package.json"])

    assert result.status is ScanStatus.NO_COVERAGE
    assert result.uncovered_manifests == ("package.json",)
    assert "Sin cobertura" in to_text(result)


def test_manifest_without_lockfile_makes_the_scan_partial(monkeypatch):
    result = run_scan(
        monkeypatch, report=REPORT, files=["uv.lock", "pyproject.toml", "web/package.json"]
    )

    assert result.status is ScanStatus.PARTIAL
    assert result.uncovered_manifests == ("web/package.json",)


def test_document_is_json_with_severity_names(monkeypatch):
    result = run_scan(monkeypatch, report=REPORT)

    document = json.loads(json.dumps(to_document(result)))

    assert document["status"] == "ok"
    assert document["findings"][0]["severity"] == "HIGH"
    assert document["findings"][0]["scanned_at"] == SCANNED_AT.isoformat()


@pytest.mark.parametrize("value", ["shop", "acme/..", "acme/shop/extra", "-x/shop", "acme/sh op"])
def test_invalid_repository_names_are_rejected(value):
    with pytest.raises(ValueError):
        RepoRef.parse(value)


def test_partial_scan_without_findings_does_not_read_as_clean(monkeypatch):
    report = {"Results": [{"Target": "uv.lock", "Class": "lang-pkgs"}]}

    result = run_scan(monkeypatch, report=report, files=["uv.lock", "web/package.json"])

    assert result.status is ScanStatus.PARTIAL
    assert "Análisis parcial" in to_text(result)


def test_requested_tag_is_recorded_instead_of_a_detached_head(monkeypatch):
    result = run_scan(monkeypatch, report=REPORT, branch="v1.0.0", head="HEAD")

    assert (result.branch, result.findings[0].branch) == ("v1.0.0", "v1.0.0")


def test_rejected_repository_value_is_not_echoed_because_it_may_carry_a_token():
    with pytest.raises(ValueError) as error:
        RepoRef.parse("https://x:dummy-secret@github.com/acme/shop")

    assert "dummy-secret" not in str(error.value)
