from pathlib import Path

import pytest

from rc_triage.adapters.config_file import load_config, parse_config_text
from rc_triage.core.config import ConfigError, NotificationConfig, parse_config
from rc_triage.core.workflow_config import TOKEN_SLOTS, workflow_notifications
from rc_triage.models import Severity

PROJECT_ROOT = Path(__file__).parent.parent


def config(**owner):
    return {"owners": [{"name": "acme"} | owner]}


def test_defaults_include_everything_and_skip_archived_and_forks():
    parsed = parse_config(config())

    assert parsed.owners[0].include == ("*",)
    assert (parsed.concurrency, parsed.exclude_archived, parsed.exclude_forks) == (4, True, True)


def test_example_configuration_is_valid_for_the_workflow():
    parsed = load_config(PROJECT_ROOT / "config.example.yaml")

    assert parsed.severity_min is Severity.HIGH  # What the reports list.
    assert workflow_notifications(parsed) == NotificationConfig(
        sender="avisos@example.com",
        recipients=("persona@example.com",),
        assignee="",
        severity_min=Severity.HIGH,
        timezone="UTC",
    )
    assert [(o.name, o.token_env) for o in parsed.owners] == [
        ("usuario-de-ejemplo", "TOKEN_1"),
        ("organizacion-de-ejemplo", "TOKEN_2"),
    ]


def test_workflow_accepts_every_slot_and_the_same_one_twice():
    owners = [{"name": f"owner{n}", "token_env": slot} for n, slot in enumerate(TOKEN_SLOTS)]
    owners.append({"name": "another", "token_env": "TOKEN_1"})

    parsed = parse_config({"owners": owners, "notifications": MAIL})

    assert workflow_notifications(parsed) == parsed.notifications
    assert TOKEN_SLOTS == ("TOKEN_1", "TOKEN_2", "TOKEN_3", "TOKEN_4", "TOKEN_5")


@pytest.mark.parametrize("token_env", ["TOKEN_0", "TOKEN_6", "TOKEN_ACME", "GITHUB_TOKEN", None])
def test_workflow_rejects_a_token_variable_outside_the_slots(token_env):
    owner = {} if token_env is None else {"token_env": token_env}
    parsed = parse_config(config(**owner) | {"notifications": MAIL})

    with pytest.raises(ConfigError) as error:
        workflow_notifications(parsed)

    message = str(error.value)
    assert "acme" in message and ", ".join(TOKEN_SLOTS) in message
    assert "TOKEN_ACME" not in message  # The rejected value may be a secret.


def test_workflow_names_every_owner_outside_the_slots():
    owners = [{"name": "acme"}, {"name": "globex", "token_env": "TOKEN_1"}, {"name": "initech"}]

    with pytest.raises(ConfigError, match="en acme, initech:"):
        workflow_notifications(parse_config({"owners": owners, "notifications": MAIL}))


def test_workflow_needs_the_notifications_section():
    with pytest.raises(ConfigError, match="notifications"):
        workflow_notifications(parse_config(config(token_env="TOKEN_1")))


def test_local_configuration_accepts_any_variable_name():
    assert parse_config(config(token_env="MY_TOKEN")).owners[0].token_env == "MY_TOKEN"


def test_time_zone_defaults_to_utc_and_accepts_iana_names():
    parsed = parse_config(config() | {"notifications": MAIL})
    zoned = parse_config(config() | {"notifications": MAIL | {"timezone": "Europe/Madrid"}})

    assert parsed.notifications.timezone == "UTC"
    assert zoned.notifications.timezone == "Europe/Madrid"


@pytest.mark.parametrize(
    "value", ["", "europe/madrid", "Mars/Olympus", "localtime", "-05:00", None, 5, ["UTC"]]
)
def test_invalid_time_zone_is_rejected(value):
    with pytest.raises(ConfigError, match="notifications.timezone"):
        parse_config(config() | {"notifications": MAIL | {"timezone": value}})


@pytest.mark.parametrize(
    "text, expected",
    [
        ("owners: [", "no es YAML válido en la línea 1"),
        ("since: 2026-02-30", "no es YAML válido"),
    ],
)
def test_unreadable_text_is_a_configuration_error_without_its_content(text, expected):
    with pytest.raises(ConfigError) as error:
        parse_config_text(text, source="la fuente")

    assert str(error.value) == f"la fuente {expected}"


def test_file_that_is_not_utf_8_is_a_configuration_error(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_bytes(b"owners: \xff")

    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(path)


def test_severity_threshold_defaults_to_medium_and_accepts_the_other_levels():
    assert parse_config(config()).severity_min is Severity.MEDIUM
    assert parse_config(config() | {"severity_min": "CRITICAL"}).severity_min is Severity.CRITICAL
    assert parse_config(config() | {"severity_min": "LOW"}).severity_min is Severity.LOW


@pytest.mark.parametrize(
    "data",
    [
        None,
        {"owners": []},
        config(exlude=["x"]),
        config() | {"concurency": 2},
        config() | {"concurrency": 0},
        config() | {"concurrency": True},
        config() | {"exclude_forks": "no"},
        config(include="shop"),
        config(branches=["main"]),
        config(name="acme/shop"),
        {"owners": [{"name": "acme"}, {"name": "ACME"}]},
        config() | {"severity_min": "UNKNOWN"},
        config() | {"severity_min": "medium"},
        config() | {"severity_min": None},
        config() | {"severity_min": ["HIGH"]},
        config() | {"severity_min": 2},
    ],
)
def test_invalid_configuration_is_rejected(data):
    with pytest.raises(ConfigError):
        parse_config(data)


def test_token_pasted_as_variable_name_is_rejected_without_echoing_it():
    with pytest.raises(ConfigError) as error:
        parse_config(config(token_env="ghp_abc123"))

    assert "ghp_abc123" not in str(error.value)


MAIL = {"sender": "a@example.invalid", "recipients": ["b@example.invalid"]}


def test_notifications_are_optional_and_default_to_high_without_assignee():
    assert parse_config(config()).notifications is None
    notifications = parse_config(config() | {"notifications": MAIL}).notifications

    assert (notifications.severity_min, notifications.assignee) == (Severity.HIGH, "")


@pytest.mark.parametrize(
    "change",
    [
        {"recipient": ["b@example.invalid"]},
        {"sender": None},
        {"sender": "not-an-address"},
        {"sender": "a@example.invalid\nBcc: x@example.invalid"},
        {"recipients": []},
        {"recipients": "b@example.invalid"},
        {"recipients": ["b@example.invalid", 3]},
        {"recipients": [f"u{i}@example.invalid" for i in range(51)]},
        {"assignee": ""},
        {"assignee": None},
        {"assignee": "a user"},
        {"severity_min": "UNKNOWN"},
        {"severity_min": "high"},
    ],
)
def test_invalid_notifications_are_rejected(change):
    with pytest.raises(ConfigError):
        parse_config(config() | {"notifications": MAIL | change})


@pytest.mark.parametrize("value", [None, [], "x", {}, {"sender": "a@example.invalid"}])
def test_incomplete_notifications_are_rejected(value):
    with pytest.raises(ConfigError):
        parse_config(config() | {"notifications": value})


def test_rejected_address_is_not_echoed():
    with pytest.raises(ConfigError) as error:
        parse_config(config() | {"notifications": MAIL | {"recipients": ["secret@x"]}})

    assert "secret@x" not in str(error.value)
