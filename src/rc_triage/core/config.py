import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from rc_triage.core.day import DEFAULT_TIMEZONE, is_timezone
from rc_triage.models import OWNER_PATTERN, Severity

_ENV_NAME_PATTERN = re.compile(r"[A-Z_][A-Z0-9_]*")
_MAX_CONCURRENCY = 16
_EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_MAX_RECIPIENTS = 50  # Limit of the email API.
# UNKNOWN is not a threshold: it is never hidden.
_THRESHOLDS = tuple(s.name for s in Severity if s is not Severity.UNKNOWN)


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class OwnerConfig:
    name: str
    token_env: str = "GITHUB_TOKEN"
    include: tuple[str, ...] = ("*",)
    exclude: tuple[str, ...] = ()
    branches: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class NotificationConfig:
    sender: str
    recipients: tuple[str, ...]
    assignee: str = ""  # GitHub user for the issues. Empty: nobody.
    severity_min: Severity = Severity.HIGH
    timezone: str = DEFAULT_TIMEZONE  # IANA name. Its calendar day is the day of an email.


@dataclass(frozen=True)
class Config:
    owners: tuple[OwnerConfig, ...]
    concurrency: int = 4
    exclude_archived: bool = True
    exclude_forks: bool = True
    severity_min: Severity = Severity.MEDIUM
    notifications: NotificationConfig | None = None  # Required only to notify.


def parse_config(data: object) -> Config:
    """Unknown keys are errors: a misspelled filter must not be silently ignored."""
    root = _mapping(data, "la configuración", Config.__dataclass_fields__)
    raw_owners = root.get("owners")
    if not isinstance(raw_owners, list) or not raw_owners:
        raise ConfigError("owners debe ser una lista con al menos un elemento")
    owners = tuple(map(_owner, raw_owners))
    names = [o.name.lower() for o in owners]
    if len(names) != len(set(names)):
        raise ConfigError("hay dueños repetidos en owners")
    concurrency = root.get("concurrency", Config.concurrency)
    if type(concurrency) is not int or not 1 <= concurrency <= _MAX_CONCURRENCY:
        raise ConfigError(f"concurrency debe ser un entero entre 1 y {_MAX_CONCURRENCY}")
    return Config(
        owners=owners,
        concurrency=concurrency,
        exclude_archived=_boolean(root, "exclude_archived"),
        exclude_forks=_boolean(root, "exclude_forks"),
        severity_min=_threshold(root, "severity_min", Config.severity_min),
        notifications=(
            _notifications(root["notifications"]) if "notifications" in root else None
        ),
    )


def _notifications(data: object) -> NotificationConfig:
    # Addresses are not echoed in errors: they end up in logs.
    raw = _mapping(data, "notifications", NotificationConfig.__dataclass_fields__)
    sender = raw.get("sender")
    if not _is_email(sender):
        raise ConfigError("notifications.sender debe ser una dirección de correo")
    recipients = raw.get("recipients")
    if (
        not isinstance(recipients, list)
        or not 1 <= len(recipients) <= _MAX_RECIPIENTS
        or not all(map(_is_email, recipients))
    ):
        raise ConfigError(
            "notifications.recipients debe ser una lista de 1 a "
            f"{_MAX_RECIPIENTS} direcciones de correo"
        )
    assignee = raw.get("assignee", NotificationConfig.assignee)
    if "assignee" in raw and (
        not isinstance(assignee, str) or not re.fullmatch(OWNER_PATTERN, assignee)
    ):
        raise ConfigError("notifications.assignee debe ser un usuario de GitHub")
    timezone = raw.get("timezone", NotificationConfig.timezone)
    if not is_timezone(timezone):
        raise ConfigError(
            "notifications.timezone debe ser una zona horaria IANA escrita con sus mayúsculas, "
            "por ejemplo UTC o Europe/Madrid"
        )
    return NotificationConfig(
        sender=sender,
        recipients=tuple(recipients),
        assignee=assignee,
        severity_min=_threshold(
            raw, "severity_min", NotificationConfig.severity_min, "notifications."
        ),
        timezone=timezone,
    )


def _is_email(value: object) -> bool:
    return isinstance(value, str) and _EMAIL_PATTERN.fullmatch(value) is not None


def _owner(data: object) -> OwnerConfig:
    raw = _mapping(data, "cada elemento de owners", OwnerConfig.__dataclass_fields__)
    name = raw.get("name")
    if not isinstance(name, str) or not re.fullmatch(OWNER_PATTERN, name):
        raise ConfigError("cada dueño necesita un name válido de GitHub")
    token_env = raw.get("token_env", OwnerConfig.token_env)
    if not isinstance(token_env, str) or not _ENV_NAME_PATTERN.fullmatch(token_env):
        # The value is not echoed: it may be a token pasted by mistake.
        raise ConfigError(
            f"{name}: token_env debe ser el nombre de una variable de entorno en mayúsculas"
        )
    branches = raw.get("branches") or {}
    if not isinstance(branches, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in branches.items()
    ):
        raise ConfigError(f"{name}: branches debe asociar repositorio con rama")
    return OwnerConfig(
        name=name,
        token_env=token_env,
        include=_patterns(raw, "include", OwnerConfig.include, name),
        exclude=_patterns(raw, "exclude", OwnerConfig.exclude, name),
        branches=dict(branches),
    )


def _mapping(data: object, label: str, allowed: Collection[str]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigError(f"{label} debe ser un mapa de claves y valores")
    if unknown := sorted(str(key) for key in data if key not in allowed):
        raise ConfigError(f"claves desconocidas en {label}: {', '.join(unknown)}")
    return data


def _patterns(
    raw: dict[str, Any], key: str, default: tuple[str, ...], owner: str
) -> tuple[str, ...]:
    if key not in raw:
        return default
    value = raw[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{owner}: {key} debe ser una lista de nombres o patrones")
    return tuple(value)


def _threshold(
    raw: dict[str, Any], key: str, default: Severity, prefix: str = ""
) -> Severity:
    value = raw.get(key, default.name)
    if value not in _THRESHOLDS:
        raise ConfigError(f"{prefix}{key} debe ser uno de: {', '.join(_THRESHOLDS)}")
    return Severity[value]


def _boolean(root: dict[str, Any], key: str) -> bool:
    value = root.get(key, True)
    if not isinstance(value, bool):
        raise ConfigError(f"{key} debe ser true o false")
    return value
