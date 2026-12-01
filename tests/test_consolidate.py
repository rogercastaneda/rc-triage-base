import json
from datetime import UTC, datetime
from pathlib import Path

from rc_triage.core.compare import compare
from rc_triage.core.consolidate import consolidate, merge_findings
from rc_triage.core.export import CSV_COLUMNS, to_csv_rows
from rc_triage.core.parser import parse_report
from rc_triage.core.summary import summary_text
from rc_triage.models import (
    FindingState,
    Notice,
    ScannerInfo,
    ScanResult,
    ScanStatus,
    TrackedFinding,
)

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def scanned(repo, fixture):
    report = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))
    targets, findings = parse_report(report, repo=repo, branch="main", scanned_at=NOW)
    status = ScanStatus.OK if targets else ScanStatus.NO_COVERAGE
    return ScanResult(repo, status, NOW, "main", targets=targets, findings=findings)


def sample():
    return [
        scanned("acme/web", "trivy_report.json"),
        scanned("acme/docs", "trivy_no_lockfiles.json"),
        ScanResult("acme/api", ScanStatus.FAILED, NOW, error="git clone: código 128"),
        scanned("acme/admin", "trivy_report.json"),
    ]


def test_dataset_summarizes_every_repository_including_failures():
    document = consolidate(
        compare(sample(), None), [], scanner=ScannerInfo("1", "2"), generated_at=NOW
    )

    assert document["summary"] == {
        "repositories": 4,
        "statuses": {"ok": 2, "partial": 0, "no_coverage": 1, "failed": 1},
        "findings": 10,
        "production_findings": 6,
    }
    assert [r["repo"] for r in document["repositories"]] == [
        "acme/admin",
        "acme/api",
        "acme/docs",
        "acme/web",
    ]
    json.dumps(document)


def test_production_findings_come_first_then_severity():
    findings = merge_findings(sample())

    assert [f.dev for f in findings] == [False] * 6 + [True] * 4
    assert [f.severity.name for f in findings[:3]] == ["CRITICAL", "CRITICAL", "HIGH"]
    assert [f.repo for f in findings[:2]] == ["acme/admin", "acme/web"]


def test_csv_rows_have_every_column_as_text():
    row = to_csv_rows(compare(sample(), None).findings)[0]

    assert tuple(row) == CSV_COLUMNS
    assert (row["severity"], row["dev"], row["vendor_ids"]) == (
        "CRITICAL",
        "false",
        "GHSA-jf85-cpcp-j695",
    )


def test_csv_neutralizes_formulas_and_keeps_scoped_package_names():
    report = {
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-0000-0001",
                        "PkgName": "@scope/name",
                        "Title": '=HYPERLINK("http://example.invalid")',
                    }
                ],
            }
        ]
    }
    _, findings = parse_report(report, repo="acme/web", branch="main", scanned_at=NOW)

    row = to_csv_rows([TrackedFinding(f, FindingState.EXISTING) for f in findings])[0]

    assert row["title"].startswith("'=")
    assert row["package"] == "@scope/name"


def test_summary_lists_most_affected_first_and_never_shows_zero_for_unscanned():
    text = summary_text(sample(), [Notice("acme/old", "omitido: archivado")])
    rows = {line.split()[0]: line.split() for line in text.splitlines() if line.startswith("acme/")}

    assert list(rows)[:2] == ["acme/admin", "acme/web"]
    assert "0" not in rows["acme/api"]
    assert "git clone: código 128" in text
    assert "omitido: archivado" in text
