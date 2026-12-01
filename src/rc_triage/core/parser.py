from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import datetime
from typing import Any

from rc_triage.models import Finding, Severity, Target

Json = Mapping[str, Any]


def parse_report(
    report: Json, *, repo: str, branch: str, scanned_at: datetime
) -> tuple[tuple[Target, ...], tuple[Finding, ...]]:
    results = tuple(r for r in report.get("Results") or () if r.get("Class") == "lang-pkgs")
    findings = (f for r in results for f in _findings(r, repo, branch, scanned_at))
    # Development entries go first, so a production one wins when both describe the same finding.
    unique = {
        (f.repo, f.lockfile, f.package, f.installed_version, f.vulnerability_id): f
        for f in sorted(findings, key=lambda f: not f.dev)
    }
    return tuple(map(_target, results)), tuple(sorted(unique.values(), key=_priority))


def _target(result: Json) -> Target:
    packages = result.get("Packages") or ()
    return Target(
        lockfile=result["Target"],
        ecosystem=result.get("Type", ""),
        packages=len(packages),
        dev_packages=sum(bool(p.get("Dev")) for p in packages),
    )


def _findings(result: Json, repo: str, branch: str, scanned_at: datetime) -> Iterator[Finding]:
    is_dev = _dev_lookup(result.get("Packages") or ())
    for vulnerability in result.get("Vulnerabilities") or ():
        fixed_version = vulnerability.get("FixedVersion", "")
        yield Finding(
            repo=repo,
            branch=branch,
            lockfile=result["Target"],
            ecosystem=result.get("Type", ""),
            package=vulnerability["PkgName"],
            installed_version=vulnerability.get("InstalledVersion", ""),
            fixed_version=fixed_version,
            has_fix=bool(fixed_version) or vulnerability.get("Status") == "fixed",
            vulnerability_id=vulnerability["VulnerabilityID"],
            vendor_ids=tuple(vulnerability.get("VendorIDs") or ()),
            severity=Severity.__members__.get(vulnerability.get("Severity", ""), Severity.UNKNOWN),
            title=vulnerability.get("Title", ""),
            url=vulnerability.get("PrimaryURL", ""),
            dev=is_dev(vulnerability),
            scanned_at=scanned_at,
        )


def _dev_lookup(packages: Sequence[Json]) -> Callable[[Json], bool]:
    """Trivy flags dev dependencies on packages only, so vulnerabilities are joined back to them."""
    by_uid = {
        uid: bool(p.get("Dev"))
        for p in packages
        if (uid := (p.get("Identifier") or {}).get("UID"))
    }
    prod_ids = {p.get("ID") for p in packages if not p.get("Dev")}
    dev_only_ids = {p["ID"] for p in packages if p.get("Dev") and p.get("ID")} - prod_ids

    def is_dev(vulnerability: Json) -> bool:
        uid = (vulnerability.get("PkgIdentifier") or {}).get("UID")
        return by_uid[uid] if uid in by_uid else vulnerability.get("PkgID") in dev_only_ids

    return is_dev


def _priority(finding: Finding) -> tuple[bool, int, str, str, str]:
    return (
        not finding.has_fix,
        -finding.severity,
        finding.lockfile,
        finding.package,
        finding.vulnerability_id,
    )
