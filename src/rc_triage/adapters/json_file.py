import json
from pathlib import Path
from typing import Any


def read_json(path: Path, error_type: type[ValueError]) -> tuple[Any] | None:
    """None only when there is no file: anything else that cannot be read is an error.

    The document comes wrapped, so that a file holding `null` is not taken for a missing one.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        if path.is_symlink():
            raise error_type(f"{path} es un enlace a un archivo que no existe") from None
        return None
    except UnicodeDecodeError:
        raise error_type(f"{path} no es texto UTF-8") from None
    except OSError as error:
        raise error_type(f"no se pudo leer {path}: {error.strerror}") from None
    try:
        return (json.loads(text),)
    except (ValueError, RecursionError):
        raise error_type(f"{path} no es JSON válido") from None
