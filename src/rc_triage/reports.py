"""History across runs: the previous dataset comes from the reports branch and goes back to it."""

import shutil
from pathlib import Path

from rc_triage.adapters.notification_files import load_state
from rc_triage.adapters.previous_file import load_previous
from rc_triage.adapters.reports_branch import (
    branch_exists,
    clone_branch,
    commit_and_push,
    create_branch,
)
from rc_triage.core.links import BRANCH
from rc_triage.core.notification_state import STATE_FILE, NotificationState
from rc_triage.core.wording import timestamp
from rc_triage.models import PreviousDataset, StepError
from rc_triage.outputs import DATASET, OUTPUT_FILES

# Published name and the output file it is a copy of. GitHub renders README.md on the branch page.
PUBLISHED = {name: name for name in OUTPUT_FILES} | {"README.md": "report.md"}


def fetch_previous(url: str, workdir: Path, output: Path, *, token: str) -> PreviousDataset | None:
    """Leaves the previous dataset in the output folder and the branch ready in workdir.

    None only when the branch does not exist. Any other problem raises, so that a run can never
    become a baseline and overwrite the history.
    """
    destination = output / DATASET
    if destination.exists() or workdir.exists():
        raise StepError(
            f"{destination} y {workdir} no deben existir antes de traer la ejecución anterior"
        )
    if not branch_exists(url, token=token):
        create_branch(workdir)
        return None
    clone_branch(url, workdir, token=token)
    source = workdir / DATASET
    previous = load_previous(source)
    if previous is None:
        raise StepError(f"la rama {BRANCH} existe pero no contiene {DATASET}")
    output.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    return previous


def publish_reports(url: str, workdir: Path, output: Path, *, token: str) -> str:
    """Returns the published commit. Publishes every file or nothing."""
    _require_prepared(workdir)
    files = {name: output / source for name, source in PUBLISHED.items()}
    missing = sorted({path.name for path in files.values() if not path.is_file()})
    # The next run must be able to read what is published now.
    dataset = load_previous(output / DATASET)
    if missing or dataset is None:
        raise StepError(f"faltan resultados en {output}: {', '.join(missing)}")
    message = f"Reportes del {timestamp(dataset.generated_at)}"
    return commit_and_push(workdir, url, files, message, token=token)


def read_notification_state(workdir: Path) -> NotificationState | None:
    """From the fetched branch. None only when nothing was ever notified: a folder that was
    not prepared, or a state that cannot be read, raises.
    """
    _require_prepared(workdir)
    return load_state(workdir / STATE_FILE)


def publish_state(url: str, workdir: Path, source: Path, *, token: str) -> str:
    """Adds the notification state on top of the reports published in this run."""
    _require_prepared(workdir)
    # The next run must be able to read what is stored now.
    if load_state(source) is None:
        raise StepError(f"no existe {source}")
    return commit_and_push(
        workdir, url, {STATE_FILE: source}, "Estado de los avisos", token=token
    )


def _require_prepared(workdir: Path) -> None:
    if not (workdir / ".git").is_dir():
        raise StepError(f"{workdir} no está preparada: primero hay que traer la ejecución anterior")
