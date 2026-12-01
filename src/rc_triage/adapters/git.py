import base64
import os
from dataclasses import dataclass
from pathlib import Path

from rc_triage.adapters.process import run

_CLONE_TIMEOUT_SECONDS = 300


@dataclass(frozen=True)
class Checkout:
    branch: str
    commit: str
    files: tuple[str, ...] = ()


def shallow_clone(url: str, destination: Path, *, branch: str | None, token: str) -> Checkout:
    env = git_environment(token)
    branch_option = [f"--branch={branch}"] if branch else []
    run(
        ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", *branch_option,
         "--", url, str(destination)],
        step="git clone",
        env=env,
        timeout=_CLONE_TIMEOUT_SECONDS,
    )

    def inspect(subcommand: str, *arguments: str) -> str:
        command = ["git", "-C", str(destination), subcommand, *arguments]
        return run(command, step=f"git {subcommand}", env=env, timeout=30)

    return Checkout(
        branch=inspect("rev-parse", "--abbrev-ref", "HEAD").strip(),
        commit=inspect("rev-parse", "HEAD").strip(),
        files=tuple(filter(None, inspect("ls-files", "-z").split("\0"))),
    )


def git_environment(token: str) -> dict[str, str]:
    # The token travels through the environment so it never shows up in argv, the URL or .git/config.
    # Symlinks are disabled so a scanned repository cannot point the scanner outside its own clone.
    config = [("credential.helper", ""), ("core.symlinks", "false")]
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        config.append(("http.https://github.com/.extraheader", f"AUTHORIZATION: basic {basic}"))
    inherited = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    overrides = {
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": str(len(config)),
    }
    keys = {f"GIT_CONFIG_KEY_{i}": key for i, (key, _) in enumerate(config)}
    values = {f"GIT_CONFIG_VALUE_{i}": value for i, (_, value) in enumerate(config)}
    return inherited | overrides | keys | values
