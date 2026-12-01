"""The day of an email: the calendar day in the configured time zone."""

import re
from datetime import UTC, date, datetime
from zoneinfo import ZoneInfo, available_timezones

# Needs no time zone database, which some systems do not have.
DEFAULT_TIMEZONE = "UTC"
# `date.fromisoformat` accepts other ISO 8601 spellings too.
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)


def is_timezone(name: object) -> bool:
    """An IANA name with its exact spelling: some file systems also open it in another case, and
    the name would then fail on the machine of the workflow.
    """
    return isinstance(name, str) and (name == DEFAULT_TIMEZONE or name in available_timezones())


def day_in(moment: datetime, timezone: str) -> date:
    """`moment` must carry its time zone: a naive one would be read as local time."""
    zone = UTC if timezone == DEFAULT_TIMEZONE else ZoneInfo(timezone)
    return moment.astimezone(zone).date()


def parse_day(value: str) -> date:
    """Only YYYY-MM-DD."""
    if not _DAY.fullmatch(value):
        raise ValueError("se espera una fecha AAAA-MM-DD")
    return date.fromisoformat(value)
