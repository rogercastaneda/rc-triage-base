import pytest

from rc_triage.core.coverage import uncovered_manifests


@pytest.mark.parametrize(
    ("files", "analyzed"),
    [
        (["package.json"], ["pnpm-lock.yaml"]),
        (["package.json", "apps/web/package.json"], ["pnpm-lock.yaml"]),
        (["factory/package.json"], ["factory/pnpm-lock.yaml"]),
        (["app/build.gradle.kts"], ["app/gradle.lockfile"]),
        (["node_modules/x/package.json", "vendor/y/composer.json"], []),
        (["go.mod", "api/requirements.txt"], ["go.mod", "api/requirements.txt"]),
        (["README.md", "go.sum", "vendor/z/go.mod"], []),
    ],
)
def test_covered_or_irrelevant_files_are_not_reported(files, analyzed):
    assert uncovered_manifests(files, analyzed) == ()


@pytest.mark.parametrize(
    ("files", "analyzed"),
    [
        (["package.json"], []),
        (["package.json"], ["composer.lock"]),
        (["web/package.json"], ["api/package-lock.json"]),
        (["package.json"], ["web/package-lock.json"]),
    ],
)
def test_manifest_without_a_matching_lockfile_at_or_above_it_is_reported(files, analyzed):
    assert uncovered_manifests(files, analyzed) == tuple(files)


@pytest.mark.parametrize(
    "path",
    [
        "apps/web/package-lock.json",
        "go.mod",
        "Cargo.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "npm-shrinkwrap.json",
        "pdm.lock",
    ],
)
def test_dependency_file_that_was_not_analyzed_is_reported_even_if_another_one_was(path):
    assert uncovered_manifests(["pnpm-lock.yaml", path], ["pnpm-lock.yaml"]) == (path,)


@pytest.mark.parametrize("path", [".gitmodules", "pom.xml", "Pipfile.lock", "packages.config"])
def test_content_that_is_never_fully_analyzed_is_reported(path):
    assert uncovered_manifests([path], [path]) == (path,)
