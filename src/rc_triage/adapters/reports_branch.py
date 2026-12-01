"""Git operations on the orphan branch that stores the reports."""

import shutil
from collections.abc import Mapping
from pathlib import Path

from rc_triage.adapters.git import git_environment
from rc_triage.adapters.process import run
from rc_triage.core.links import BRANCH

_REF = f"refs/heads/{BRANCH}"
_TIMEOUT_SECONDS = 120
_IDENTITY = {
    f"GIT_{role}_{key}": value
    for role in ("AUTHOR", "COMMITTER")
    for key, value in (
        ("NAME", "github-actions[bot]"),
        ("EMAIL", "41898282+github-actions[bot]@users.noreply.github.com"),
    )
}


def branch_exists(url: str, *, token: str) -> bool:
    """False only when the remote answered and has no such branch. Failing to ask is an error."""
    output = _git("ls-remote", "--heads", "--", url, _REF, token=token)
    # ls-remote matches the tail of a name, so the full one is compared.
    return any(line.split("\t")[-1] == _REF for line in output.splitlines())


def clone_branch(url: str, workdir: Path, *, token: str) -> None:
    _git(
        "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags",
        f"--branch={BRANCH}", "--", url, str(workdir),
        token=token,
    )


def create_branch(workdir: Path) -> None:
    """An empty repository: its first commit has no parent."""
    _git("init", "--quiet", f"--initial-branch={BRANCH}", "--", str(workdir), token="")


def commit_and_push(
    workdir: Path, url: str, files: Mapping[str, Path], message: str, *, token: str
) -> str:
    """Pushes one commit on top of what was fetched. Rejected if the remote moved since then."""

    def git(*arguments: str, credential: str = "") -> str:
        return _git("-C", str(workdir), *arguments, token=credential)

    # Empty when the branch has no commits, which the lease reads as "must not exist".
    parent = git("for-each-ref", "--format=%(objectname)", _REF).strip()
    for name, source in files.items():
        shutil.copyfile(source, workdir / name)
    git("add", "--force", "--", *files)
    git("commit", "--quiet", "--allow-empty", f"--message={message}")
    git(
        "push", "--quiet", f"--force-with-lease={_REF}:{parent}", "--", url, f"HEAD:{_REF}",
        credential=token,
    )
    return git("rev-parse", "HEAD").strip()


def _git(*arguments: str, token: str) -> str:
    # A global option such as -C comes before the subcommand that names the step.
    subcommand = arguments[2] if arguments[0] == "-C" else arguments[0]
    return run(
        ["git", *arguments],
        step=f"git {subcommand}",
        env=git_environment(token) | _IDENTITY,
        timeout=_TIMEOUT_SECONDS,
    )
