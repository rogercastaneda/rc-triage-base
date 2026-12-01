import hashlib
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from rc_triage import install_tools
from rc_triage.adapters.releases import install
from rc_triage.core.releases import TRIVY, UV, Release
from rc_triage.models import StepError

SOURCES = Path(__file__).parent.parent / "src"


def release(tmp_path, members=None, *, member="tool-dir/tool", sha256=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in (members or {"tool-dir/tool": b"binary"}).items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    path = tmp_path / "tool.tar.gz"
    path.write_bytes(buffer.getvalue())
    digest = sha256 or hashlib.sha256(buffer.getvalue()).hexdigest()
    return Release("tool", "1.0.0", path.as_uri(), digest, member)


def test_verified_archive_installs_only_the_executable(tmp_path):
    members = {"tool-dir/tool": b"binary", "../escape": b"no", "other": b"no"}
    target = tmp_path / "bin"

    path = install(release(tmp_path, members), target)

    assert path.read_bytes() == b"binary"
    assert path.stat().st_mode & 0o111
    assert [p.name for p in target.iterdir()] == ["tool"]
    assert not (tmp_path / "escape").exists()


def test_archive_with_another_hash_writes_nothing(tmp_path):
    with pytest.raises(StepError, match="sha256"):
        install(release(tmp_path, sha256="0" * 64), tmp_path / "bin")

    assert not (tmp_path / "bin").exists()


def test_archive_without_the_executable_is_an_error(tmp_path):
    with pytest.raises(StepError):
        install(release(tmp_path, member="missing"), tmp_path / "bin")

    assert not (tmp_path / "bin").exists()


def test_failed_download_is_an_error(tmp_path):
    missing = Release("tool", "1", (tmp_path / "none").as_uri(), "0" * 64, "tool")

    with pytest.raises(StepError, match="no se pudo descargar"):
        install(missing, tmp_path / "bin")


@pytest.mark.parametrize("pinned, repository", [(UV, "astral-sh/uv"), (TRIVY, "aquasecurity/trivy")])
def test_pinned_releases_come_from_the_official_repository(pinned, repository):
    prefix = f"https://github.com/{repository}/releases/download/"

    assert pinned.url.startswith(prefix)
    assert pinned.version in pinned.url.removeprefix(prefix).split("/")[0]
    assert re.fullmatch(r"[0-9a-f]{64}", pinned.sha256)


def test_installer_adds_the_folder_to_the_path_of_the_job(tmp_path, monkeypatch):
    path_file = tmp_path / "github_path"
    monkeypatch.setenv("GITHUB_PATH", str(path_file))
    monkeypatch.setattr(install_tools, "install", lambda r, directory: directory / r.name)

    assert install_tools.main([str(tmp_path / "bin")]) == 0

    assert path_file.read_text("utf-8") == f"{(tmp_path / 'bin').resolve()}\n"


def test_installer_fails_without_touching_the_path(tmp_path, monkeypatch, capsys):
    path_file = tmp_path / "github_path"
    monkeypatch.setenv("GITHUB_PATH", str(path_file))

    def broken(*_):
        raise StepError("tool: la suma sha256 no coincide")

    monkeypatch.setattr(install_tools, "install", broken)

    assert install_tools.main([str(tmp_path)]) == 1

    assert not path_file.exists()
    assert "sha256" in capsys.readouterr().err


def test_installer_needs_only_the_standard_library():
    # -S leaves site-packages out, as for the runner's Python before the dependencies.
    script = "import sys; sys.path.insert(0, sys.argv[1]); import rc_triage.install_tools"

    subprocess.run([sys.executable, "-I", "-S", "-c", script, str(SOURCES)], check=True)
