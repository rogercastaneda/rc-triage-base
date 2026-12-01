from pathlib import Path

import yaml

from rc_triage.core.config import Config, ConfigError, NotificationConfig, parse_config


def load_config(path: Path) -> Config:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConfigError(f"no se pudo leer {path}: {error.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path} no es un archivo de texto UTF-8") from None
    return parse_config_text(text, source=str(path))


def parse_config_text(text: str, *, source: str) -> Config:
    """`source` names where the text comes from, for the errors."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        # Only the position: the full message quotes the content.
        mark = getattr(error, "problem_mark", None)
        where = f" en la línea {mark.line + 1}" if mark else ""
        raise ConfigError(f"{source} no es YAML válido{where}") from None
    except ValueError:
        # An impossible date, for example, which YAML only rejects while building the value.
        raise ConfigError(f"{source} no es YAML válido") from None
    return parse_config(data)


def load_notification_config(path: Path) -> NotificationConfig:
    if (notifications := load_config(path).notifications) is None:
        raise ConfigError(f"{path} no tiene la sección notifications")
    return notifications
