"""What the workflow requires of a configuration, beyond what a local command does."""

from rc_triage.core.config import Config, ConfigError, NotificationConfig

# The variables in which the workflow gives the scan and issues steps the tokens of the owners.
# A new one has to be added to those two steps too.
TOKEN_SLOTS = tuple(f"TOKEN_{number}" for number in range(1, 6))


def workflow_notifications(config: Config) -> NotificationConfig:
    """Raises ConfigError if some step of the workflow could not use the configuration."""
    if outside := [o.name for o in config.owners if o.token_env not in TOKEN_SLOTS]:
        # The rejected value is not echoed: it may be a secret pasted by mistake.
        raise ConfigError(
            f"token_env no admitido en {', '.join(outside)}: en el flujo solo vale "
            f"{', '.join(TOKEN_SLOTS)}. Sin token_env se usa GITHUB_TOKEN, que el flujo no admite"
        )
    if (notifications := config.notifications) is None:
        raise ConfigError(
            "falta la sección notifications, que el flujo necesita para las issues y el correo"
        )
    return notifications
