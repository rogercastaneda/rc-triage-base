from collections.abc import Sequence
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

from rc_triage.models import ScanStatus, Target

_JAVASCRIPT = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")
_GRADLE = ("*gradle.lockfile",)
_LOCKFILES_BY_MANIFEST = {
    "package.json": _JAVASCRIPT,
    "composer.json": ("composer.lock",),
    "pyproject.toml": ("poetry.lock", "uv.lock", "requirements.txt", "Pipfile.lock"),
    "Pipfile": ("Pipfile.lock",),
    "Cargo.toml": ("Cargo.lock",),
    "Gemfile": ("Gemfile.lock",),
    "pubspec.yaml": ("pubspec.lock",),
    "Podfile": ("Podfile.lock",),
    "build.gradle": _GRADLE,
    "build.gradle.kts": _GRADLE,
}
# Each of these must be among the analyzed targets: Trivy skips a file it cannot read, or a format
# it does not support, and still exits successfully.
_DEPENDENCY_FILES = (
    *_JAVASCRIPT, *_GRADLE, "bun.lockb", "npm-shrinkwrap.json", "composer.lock", "poetry.lock",
    "uv.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements*.txt", "Cargo.lock",
    "Gemfile.lock", "pubspec.lock", "Podfile.lock", "go.mod", "packages.lock.json",
    "packages.config", "mix.lock", "Package.resolved", "conan.lock",
)
# Never complete: submodules are not cloned, Maven is resolved without remote repositories, and
# Trivy drops development dependencies declared in the other files.
_ALWAYS_INCOMPLETE = frozenset({".gitmodules", "pom.xml", "Pipfile.lock", "packages.config"})
_VENDORED = frozenset({"node_modules", "vendor"})


def uncovered_manifests(files: Sequence[str], analyzed: Sequence[str]) -> tuple[str, ...]:
    """Dependency files left without analysis, in full or in part.

    A manifest counts as covered by a lockfile in its directory or above, as in workspaces.
    """
    lockfiles = tuple(map(PurePosixPath, analyzed))

    def is_covered(manifest: PurePosixPath) -> bool:
        directories = {manifest.parent, *manifest.parent.parents}
        accepted = _LOCKFILES_BY_MANIFEST[manifest.name]
        return any(
            lockfile.parent in directories
            and any(fnmatchcase(lockfile.name, pattern) for pattern in accepted)
            for lockfile in lockfiles
        )

    def is_incomplete(path: PurePosixPath) -> bool:
        if path.name in _ALWAYS_INCOMPLETE:
            return True
        if any(fnmatchcase(path.name, pattern) for pattern in _DEPENDENCY_FILES):
            return path not in lockfiles
        return path.name in _LOCKFILES_BY_MANIFEST and not is_covered(path)

    paths = (p for p in map(PurePosixPath, files) if not _VENDORED.intersection(p.parts))
    return tuple(sorted(str(p) for p in paths if is_incomplete(p)))


def coverage_status(targets: Sequence[Target], uncovered: Sequence[str]) -> ScanStatus:
    if not targets:
        return ScanStatus.NO_COVERAGE
    return ScanStatus.PARTIAL if uncovered else ScanStatus.OK
