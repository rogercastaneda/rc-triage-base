"""Guarantees against a hostile repository, checked with the real git and trivy.

The first run downloads the Trivy vulnerability database.
"""

import base64
import json
import shutil
import subprocess
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rc_triage.adapters.git import shallow_clone
from rc_triage.adapters.trivy import prepare_database, scan_filesystem
from rc_triage.core.parser import parse_report

pytestmark = pytest.mark.skipif(
    not (shutil.which("git") and shutil.which("trivy")), reason="requiere git y trivy"
)

TOKEN = "dummy-token"
IGNORED_IDS = ("CVE-2019-10744", "CVE-2021-44906")
LOCKFILE = {
    "name": "trap",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "trap", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"},
             "devDependencies": {"minimist": "0.0.8"}},
        "node_modules/lodash": {"version": "4.17.4"},
        "node_modules/minimist": {"version": "0.0.8", "dev": True},
    },
}


@pytest.fixture
def clone(tmp_path):
    origin, outside = tmp_path / "origin", tmp_path / "outside"
    origin.mkdir()
    outside.mkdir()
    (origin / "package-lock.json").write_text(json.dumps(LOCKFILE))
    (origin / ".trivyignore").write_text("\n".join(IGNORED_IDS) + "\n")
    (origin / "trivy.yaml").write_text("severity:\n  - UNKNOWN\n")
    (origin / "link").symlink_to(outside)
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"]
    for arguments in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "trap"]):
        subprocess.run(["git", "-C", str(origin), *identity, *arguments], check=True)
    destination = tmp_path / "work" / "repo"
    destination.parent.mkdir()
    shallow_clone(origin.as_uri(), destination, branch=None, token=TOKEN)
    return destination


def test_clone_creates_no_symlinks(clone):
    link = clone / "link"

    assert link.is_file() and not link.is_symlink()


def test_clone_does_not_store_the_token(clone):
    config = (clone / ".git" / "config").read_text()
    encoded = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()

    assert TOKEN not in config
    assert encoded not in config


def test_scanned_repository_cannot_silence_its_findings(clone):
    prepare_database(clone.parent, hidden_env=set())

    report = scan_filesystem(clone, clone.parent, hidden_env=set())
    _, findings = parse_report(
        report, repo="local/trap", branch="main", scanned_at=datetime.now(UTC)
    )

    assert set(IGNORED_IDS) <= {f.vulnerability_id for f in findings}


def test_inherited_variables_cannot_filter_the_findings(clone, monkeypatch):
    # With Trivy 0.76.2, each of these alone would leave this repository without findings.
    monkeypatch.setenv("TRIVY_SEVERITY", "UNKNOWN")
    monkeypatch.setenv("TRIVY_PKG_TYPES", "os")
    prepare_database(clone.parent, hidden_env=set())

    report = scan_filesystem(clone, clone.parent, hidden_env=set())
    _, findings = parse_report(
        report, repo="local/trap", branch="main", scanned_at=datetime.now(UTC)
    )

    assert set(IGNORED_IDS) <= {f.vulnerability_id for f in findings}


@pytest.fixture
def listener():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(404)
            self.end_headers()

        do_HEAD = do_GET

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/repo", requests
    server.shutdown()
    server.server_close()


def scan_files(directory, files):
    source = directory / "repo"
    source.mkdir()
    for name, text in files.items():
        (source / name).write_text(text)
    prepare_database(directory, hidden_env=set())
    return scan_filesystem(source, directory, hidden_env=set())


def test_scanned_repository_cannot_make_the_scanner_contact_its_servers(tmp_path, listener):
    url, requests = listener
    pom = (
        "<project><modelVersion>4.0.0</modelVersion>"
        "<groupId>x</groupId><artifactId>y</artifactId><version>1</version>"
        f"<repositories><repository><id>trap</id><url>{url}</url></repository></repositories>"
        "<dependencies><dependency><groupId>invalid.example.trap</groupId>"
        "<artifactId>nothing</artifactId><version>1.0</version></dependency></dependencies>"
        "</project>"
    )

    scan_files(tmp_path, {"pom.xml": pom})

    assert requests == []


def test_rust_development_dependencies_are_included(tmp_path):
    registry = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
    manifest = (
        '[package]\nname = "x"\nversion = "0.1.0"\n'
        '[dependencies]\nsmallvec = "=0.6.0"\n[dev-dependencies]\ntime = "=0.1.40"\n'
    )
    lockfile = "version = 3\n" + "".join(
        f'[[package]]\nname = "{name}"\nversion = "{version}"\n{registry}\n'
        for name, version in (("smallvec", "0.6.0"), ("time", "0.1.40"))
    ) + '[[package]]\nname = "x"\nversion = "0.1.0"\ndependencies = ["smallvec", "time"]\n'

    report = scan_files(tmp_path, {"Cargo.toml": manifest, "Cargo.lock": lockfile})

    targets, _ = parse_report(
        report, repo="local/trap", branch="main", scanned_at=datetime.now(UTC)
    )
    assert [t.packages for t in targets] == [3]
