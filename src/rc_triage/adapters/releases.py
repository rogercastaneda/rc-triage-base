import io
import tarfile
from http.client import HTTPException
from pathlib import Path
from urllib.request import Request, urlopen

from rc_triage.core.releases import Release, matches
from rc_triage.models import StepError

_TIMEOUT_SECONDS = 120


def install(release: Release, directory: Path) -> Path:
    """Nothing is unpacked or written unless the archive has the pinned hash."""
    archive = _download(release)
    if not matches(release, archive):
        raise StepError(
            f"{release.name} {release.version}: la suma sha256 de la descarga no coincide "
            "con la fijada en el repositorio"
        )
    # Only the executable is read, so no path from the archive reaches the file system.
    executable = _extract(release, archive)
    target = directory / release.name
    directory.mkdir(parents=True, exist_ok=True)
    target.write_bytes(executable)
    target.chmod(0o755)
    return target


def _download(release: Release) -> bytes:
    request = Request(release.url, headers={"User-Agent": "rc-triage"})
    try:
        with urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
            return response.read()
    except (OSError, HTTPException) as error:
        raise StepError(
            f"{release.name} {release.version}: no se pudo descargar ({type(error).__name__})"
        ) from None


def _extract(release: Release, archive: bytes) -> bytes:
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            member = tar.getmember(release.member)
            if member.isfile() and (content := tar.extractfile(member)):
                return content.read()
    except (tarfile.TarError, KeyError):
        pass
    raise StepError(f"{release.name}: el archivo descargado no contiene {release.member}")
