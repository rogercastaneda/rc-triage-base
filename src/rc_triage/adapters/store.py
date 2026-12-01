import csv
import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any


def write_json(document: dict[str, Any], path: Path) -> None:
    # Replaced in one step: an interrupted write must not damage the previous dataset.
    temporary = path.with_name(f"{path.name}.tmp")
    write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", temporary)
    temporary.replace(path)


def write_text(text: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_csv(rows: Iterable[Mapping[str, str]], columns: Sequence[str], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
