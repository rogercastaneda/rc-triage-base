from pathlib import Path

from rc_triage.adapters.json_file import read_json
from rc_triage.core.previous import DatasetError
from rc_triage.core.snapshot import Snapshot, parse_snapshot


def load_snapshot(path: Path) -> Snapshot:
    found = read_json(path, DatasetError)
    if found is None:
        raise DatasetError(f"no existe {path}")
    try:
        return parse_snapshot(found[0])
    except DatasetError as error:
        raise DatasetError(f"{path}: {error}") from None
