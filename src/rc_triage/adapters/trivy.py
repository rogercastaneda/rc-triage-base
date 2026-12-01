import json
import os
from collections.abc import Collection
from pathlib import Path
from typing import Any

from rc_triage.adapters.process import run
from rc_triage.core.environment import scanner_environment
from rc_triage.models import ScannerInfo, StepError

_SCAN_TIMEOUT_MINUTES = 10
_COMMON_OPTIONS = ["--config", "", "--no-progress", "--skip-version-check", "--disable-telemetry"]


def prepare_database(work_dir: Path, *, hidden_env: Collection[str]) -> ScannerInfo:
    """Downloads the database once, so parallel scans only read it."""
    env = scanner_environment(os.environ, hidden_env)
    run(
        ["trivy", "fs", "--download-db-only", *_COMMON_OPTIONS],
        step="trivy (base de datos)",
        env=env,
        timeout=_SCAN_TIMEOUT_MINUTES * 60,
        cwd=work_dir,
    )
    output = run(
        ["trivy", "version", "--format", "json"],
        step="trivy version",
        env=env,
        timeout=60,
        cwd=work_dir,
    )
    version = _decode(output)
    database = version.get("VulnerabilityDB") or {}
    return ScannerInfo(version.get("Version", ""), database.get("UpdatedAt", ""))


def scan_filesystem(source: Path, work_dir: Path, *, hidden_env: Collection[str]) -> dict[str, Any]:
    output = work_dir / "trivy.json"
    # Empty --config and --ignorefile plus a cwd outside the clone stop a scanned
    # repository from silencing its own findings.
    # --offline-scan: a scanned pom.xml declares repositories that Trivy would otherwise contact.
    # Skipping Cargo.toml: with it, Trivy drops Rust development dependencies from the report.
    command = [
        "trivy", "fs",
        "--scanners", "vuln",
        "--include-dev-deps",
        "--list-all-pkgs",
        "--skip-db-update",
        "--offline-scan",
        "--skip-files", "**/Cargo.toml",
        "--ignorefile", "",
        "--format", "json",
        "--output", str(output),
        "--timeout", f"{_SCAN_TIMEOUT_MINUTES}m",
        *_COMMON_OPTIONS,
        "--", str(source),
    ]
    run(
        command,
        step="trivy fs",
        env=scanner_environment(os.environ, hidden_env),
        timeout=_SCAN_TIMEOUT_MINUTES * 60 + 60,
        cwd=work_dir,
    )
    try:
        text = output.read_text(encoding="utf-8")
    except OSError as error:
        raise StepError(f"trivy: sin salida ({type(error).__name__})") from None
    return _decode(text)


def _decode(text: str) -> dict[str, Any]:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise StepError("trivy: salida ilegible (JSON inválido)") from None
