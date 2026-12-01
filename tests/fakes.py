"""Stand-ins for the external steps of a run: no network, no gh, no git and no trivy."""

from builders import NOW

from rc_triage import run
from rc_triage.models import RepoInfo, RepoRef, ScannerInfo, ScanResult, ScanStatus, StepError


def fake_scanners(monkeypatch, *findings, status=ScanStatus.OK, uncovered=()):
    """One repository, acme/web. The tokens are still read from the environment."""
    monkeypatch.setattr(run, "prepare_scanner", lambda _: ScannerInfo("1", "2026-01-15"))
    monkeypatch.setattr(
        run,
        "list_repositories",
        lambda _: (RepoInfo(RepoRef("acme", "web"), False, False),),
    )

    def scan_repository(repo, **_):
        if status is ScanStatus.FAILED:
            raise StepError("git clone: código 128")
        return ScanResult(
            str(repo), status, NOW, "main", findings=findings, uncovered_manifests=uncovered
        )

    monkeypatch.setattr(run, "scan_repository", scan_repository)
