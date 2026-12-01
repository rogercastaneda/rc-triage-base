"""The day of an email is the calendar day in the configured time zone."""

from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from rc_triage.core import day
from rc_triage.core.day import day_in, is_timezone, parse_day


@pytest.mark.parametrize(
    "zone, moment, expected",
    [
        ("UTC", datetime(2026, 12, 1, 23, 59, 59, tzinfo=UTC), date(2026, 12, 1)),
        ("UTC", datetime(2026, 12, 2, 0, 0, tzinfo=UTC), date(2026, 12, 2)),
        # East and west of UTC.
        ("Asia/Tokyo", datetime(2026, 12, 1, 15, 0, tzinfo=UTC), date(2026, 12, 2)),
        ("America/Bogota", datetime(2026, 12, 2, 4, 59, tzinfo=UTC), date(2026, 12, 1)),
        ("America/Bogota", datetime(2027, 1, 1, 5, 0, tzinfo=UTC), date(2027, 1, 1)),
        # Daylight saving time moves midnight: one hour ahead of UTC in winter, two in summer.
        ("Europe/Madrid", datetime(2026, 1, 15, 22, 59, tzinfo=UTC), date(2026, 1, 15)),
        ("Europe/Madrid", datetime(2026, 1, 15, 23, 0, tzinfo=UTC), date(2026, 1, 16)),
        ("Europe/Madrid", datetime(2026, 7, 15, 21, 59, tzinfo=UTC), date(2026, 7, 15)),
        ("Europe/Madrid", datetime(2026, 7, 15, 22, 0, tzinfo=UTC), date(2026, 7, 16)),
        # The same time of the day on both sides of the change of 29 March 2026.
        ("Europe/Madrid", datetime(2026, 3, 28, 22, 30, tzinfo=UTC), date(2026, 3, 28)),
        ("Europe/Madrid", datetime(2026, 3, 29, 22, 30, tzinfo=UTC), date(2026, 3, 30)),
        # The zone of the moment does not matter.
        (
            "UTC",
            datetime(2026, 12, 2, 1, 0, tzinfo=timezone(timedelta(hours=2))),
            date(2026, 12, 1),
        ),
    ],
)
def test_day_in_a_time_zone(zone, moment, expected):
    assert day_in(moment, zone) == expected


@pytest.mark.parametrize("name", ["UTC", "Europe/Madrid", "America/Bogota", "Asia/Kolkata"])
def test_iana_names_are_time_zones(name):
    assert is_timezone(name)


@pytest.mark.parametrize(
    "name",
    ["", " UTC", "europe/madrid", "Europe", "Mars/Olympus", "localtime", "UTC+2", "+02:00",
     "../etc/passwd", "/etc/localtime", "x" * 300, None, 2, ["UTC"]],
)
def test_anything_else_is_not_a_time_zone(name):
    assert not is_timezone(name)


def test_the_default_needs_no_time_zone_database(monkeypatch):
    def never(*_):
        raise AssertionError("the database must not be needed")

    monkeypatch.setattr(day, "available_timezones", never)
    monkeypatch.setattr(day, "ZoneInfo", never)

    assert is_timezone("UTC")
    assert day_in(datetime(2026, 12, 2, 0, 0, tzinfo=UTC), "UTC") == date(2026, 12, 2)


def test_day_is_parsed():
    assert parse_day("2026-12-02") == date(2026, 12, 2)


@pytest.mark.parametrize(
    "value",
    ["", "20261202", "2026-W49-3", "2026-12-2", "2026-13-01", "2026-02-30",
     "2026-12-02T10:00:00", " 2026-12-02", "2026-12-02\n", "hoy"],
)
def test_only_a_real_date_written_one_way_is_accepted(value):
    with pytest.raises(ValueError):
        parse_day(value)
