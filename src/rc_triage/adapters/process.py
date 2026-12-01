import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

from rc_triage.models import StepError


def run(
    command: Sequence[str],
    *,
    step: str,
    env: Mapping[str, str],
    timeout: int,
    cwd: Path | None = None,
) -> str:
    try:
        completed = subprocess.run(
            command,
            env=dict(env),
            cwd=cwd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise StepError(f"{step}: superó el límite de {timeout} segundos") from None
    except OSError as error:
        raise StepError(f"{step}: no se pudo ejecutar {command[0]} ({error.strerror})") from None
    if completed.returncode != 0:
        detail = " | ".join(completed.stderr.strip().splitlines()[-3:])
        raise StepError(f"{step}: código {completed.returncode}: {detail}")
    return completed.stdout
