from pathlib import Path

from rc_triage.adapters import trivy
from rc_triage.core.environment import scanner_environment

SILENCING = {
    "TRIVY_SEVERITY": "CRITICAL",
    "TRIVY_IGNORE_UNFIXED": "true",
    "TRIVY_IGNOREFILE": "/tmp/ignore",
    "TRIVY_IGNORE_POLICY": "/tmp/policy.rego",
    "TRIVY_PKG_TYPES": "os",
    "TRIVY_SKIP_DIRS": "**",
    "TRIVY_DB_REPOSITORY": "example.invalid/db",
    "TRIVY_SKIP_DB_UPDATE": "true",
    "TRIVY_CONFIG": "/tmp/trivy.yaml",
    "TRIVY_A_FLAG_FROM_A_FUTURE_VERSION": "x",
    "trivy_severity": "CRITICAL",
}
KEPT = {"PATH": "/usr/bin", "HOME": "/home/x", "TRIVY_CACHE_DIR": "/cache"}


def test_only_the_cache_location_survives_among_trivy_variables():
    assert scanner_environment(SILENCING | KEPT, hidden=()) == KEPT


def test_hidden_variables_are_removed():
    environ = KEPT | {"TOKEN_ACME": "dummy", "GH_TOKEN": "dummy"}

    assert scanner_environment(environ, hidden={"TOKEN_ACME", "GH_TOKEN"}) == KEPT


def test_every_trivy_process_receives_the_filtered_environment(monkeypatch, tmp_path):
    for name, value in (SILENCING | KEPT).items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("TOKEN_ACME", "dummy")
    received = []

    def run(command, *, env, **_):
        received.append(env)
        if "--output" in command:
            Path(command[command.index("--output") + 1]).write_text("{}", "utf-8")
        return "{}"

    monkeypatch.setattr(trivy, "run", run)

    trivy.prepare_database(tmp_path, hidden_env={"TOKEN_ACME"})
    trivy.scan_filesystem(tmp_path, tmp_path, hidden_env={"TOKEN_ACME"})

    assert len(received) == 3
    for env in received:
        assert [k for k in env if k.upper().startswith("TRIVY_")] == ["TRIVY_CACHE_DIR"]
        assert env["TRIVY_CACHE_DIR"] == "/cache"
        assert "TOKEN_ACME" not in env
