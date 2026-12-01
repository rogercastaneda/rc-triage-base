"""Tools that the workflow downloads. The pinned hash is what is trusted, not the address."""

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class Release:
    name: str
    version: str
    url: str
    sha256: str  # Of the archive for ubuntu x86_64.
    member: str  # Path of the executable inside the archive.


UV = Release(
    name="uv",
    version="0.13.10",
    url=(
        "https://github.com/astral-sh/uv/releases/download/0.13.10/"
        "uv-x86_64-unknown-linux-gnu.tar.gz"
    ),
    sha256="bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c",
    member="uv-x86_64-unknown-linux-gnu/uv",
)

TRIVY = Release(
    name="trivy",
    version="0.76.2",
    url=(
        "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/"
        "trivy_0.76.2_Linux-64bit.tar.gz"
    ),
    sha256="bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf",
    member="trivy",
)


def matches(release: Release, archive: bytes) -> bool:
    return hashlib.sha256(archive).hexdigest() == release.sha256
