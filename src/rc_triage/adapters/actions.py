"""GitHub Actions files. Outside a workflow the variables are unset."""

import os
from pathlib import Path


def append_summary(text: str) -> None:
    if not _append("GITHUB_STEP_SUMMARY", f"{text}\n\n"):
        print(f"\n{text}")


def set_output(name: str, value: str) -> None:
    _append("GITHUB_OUTPUT", f"{name}={value}\n")


def add_to_path(directory: Path) -> None:
    _append("GITHUB_PATH", f"{directory}\n")


def _append(variable: str, text: str) -> bool:
    if not (path := os.environ.get(variable)):
        return False
    with open(path, "a", encoding="utf-8") as file:
        file.write(text)
    return True
