import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from rc_triage.core.parser import parse_report
from rc_triage.models import Severity, Target

FIXTURES = Path(__file__).parent / "fixtures"
SCANNED_AT = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def parse(report):
    return parse_report(report, repo="acme/shop", branch="main", scanned_at=SCANNED_AT)


def single_result(vulnerabilities, packages=()):
    return {
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": list(packages),
                "Vulnerabilities": vulnerabilities,
            }
        ]
    }


def vulnerability(**overrides):
    return {"VulnerabilityID": "CVE-0000-0001", "PkgName": "left-pad", "Severity": "LOW"} | overrides


def test_targets_count_all_and_development_packages():
    targets, _ = parse(load("trivy_report.json"))

    assert targets == (
        Target("package-lock.json", "npm", packages=2, dev_packages=1),
        Target("composer.lock", "composer", packages=1, dev_packages=0),
    )


def test_findings_are_ordered_by_severity_then_package():
    _, findings = parse(load("trivy_report.json"))

    assert [(f.severity, f.package, f.vulnerability_id) for f in findings] == [
        (Severity.CRITICAL, "lodash", "CVE-2019-10744"),
        (Severity.CRITICAL, "minimist", "CVE-2021-44906"),
        (Severity.HIGH, "lodash", "CVE-2018-16487"),
        (Severity.HIGH, "lodash", "CVE-2020-8203"),
        (Severity.MEDIUM, "minimist", "CVE-2020-7598"),
    ]


def test_development_flag_comes_from_the_package_list():
    _, findings = parse(load("trivy_report.json"))

    assert {(f.package, f.dev) for f in findings} == {("lodash", False), ("minimist", True)}


def test_finding_carries_the_normalized_record():
    _, findings = parse(load("trivy_report.json"))

    critical = findings[1]

    assert (critical.repo, critical.branch, critical.lockfile) == (
        "acme/shop",
        "main",
        "package-lock.json",
    )
    assert (critical.installed_version, critical.fixed_version) == ("0.0.8", "1.2.6, 0.2.4")
    assert critical.vendor_ids == ("GHSA-xvch-5gv4-984h",)
    assert critical.has_fix
    assert critical.scanned_at == SCANNED_AT


def test_fixable_findings_come_before_unfixable_ones():
    report = single_result(
        [
            vulnerability(VulnerabilityID="CVE-0000-0001", Severity="CRITICAL"),
            vulnerability(VulnerabilityID="CVE-0000-0002", Severity="LOW", FixedVersion="2.0.0"),
        ]
    )

    _, findings = parse(report)

    assert [(f.vulnerability_id, f.has_fix) for f in findings] == [
        ("CVE-0000-0002", True),
        ("CVE-0000-0001", False),
    ]


@pytest.mark.parametrize("raw", ["NEGLIGIBLE", "", None])
def test_unrecognized_severity_is_unknown(raw):
    _, findings = parse(single_result([vulnerability(Severity=raw)]))

    assert findings[0].severity is Severity.UNKNOWN


def test_repeated_vulnerability_is_reported_once():
    _, findings = parse(single_result([vulnerability(), vulnerability()]))

    assert len(findings) == 1


def test_package_used_in_production_is_not_marked_development():
    packages = [{"ID": "left-pad@1.0.0", "Dev": True}, {"ID": "left-pad@1.0.0"}]

    _, findings = parse(single_result([vulnerability(PkgID="left-pad@1.0.0")], packages))

    assert findings[0].dev is False


def test_report_without_results_has_no_targets():
    assert parse(load("trivy_no_lockfiles.json")) == ((), ())


def test_results_other_than_language_packages_are_ignored():
    report = {"Results": [{"Target": "Dockerfile", "Class": "config", "Type": "dockerfile"}]}

    assert parse(report) == ((), ())


@pytest.mark.parametrize("order", [(False, True), (True, False)])
def test_production_entry_wins_when_a_finding_is_duplicated(order):
    packages = [
        {"ID": "left-pad@1.0.0", "Identifier": {"UID": str(dev)}, "Dev": dev} for dev in order
    ]
    vulnerabilities = [vulnerability(PkgIdentifier={"UID": str(dev)}) for dev in order]

    _, findings = parse(single_result(vulnerabilities, packages))

    assert [f.dev for f in findings] == [False]
