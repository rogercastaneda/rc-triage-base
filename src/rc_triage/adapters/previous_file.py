from pathlib import Path

from rc_triage.adapters.json_file import read_json
from rc_triage.core.previous import DatasetError, parse_dataset
from rc_triage.models import PreviousDataset


def load_previous(path: Path) -> PreviousDataset | None:
    """None only when there is no file: anything else that cannot be read is an error."""
    found = read_json(path, DatasetError)
    if found is None:
        return None
    try:
        return parse_dataset(found[0])
    except DatasetError as error:
        raise DatasetError(f"{path}: {error}") from None
