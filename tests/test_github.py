import io
import json
from http.client import IncompleteRead

import pytest

from rc_triage.adapters import github
from rc_triage.core.github_api import next_page, retry_delay
from rc_triage.models import StepError


@pytest.mark.parametrize(
    ("status", "headers", "expected"),
    [
        (429, {"Retry-After": "7"}, 7),
        (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "130"}, 31),
        (429, {}, 60),
        (403, {}, None),
        (401, {"Retry-After": "7"}, None),
        (500, {}, None),
    ],
)
def test_retry_delay_only_for_rate_limits(status, headers, expected):
    assert retry_delay(status, headers, now=100) == expected


def test_next_page_is_read_from_the_link_header():
    header = (
        '<https://api.github.com/user/repos?page=2>; rel="next", '
        '<https://api.github.com/user/repos?page=5>; rel="last"'
    )

    assert next_page(header) == "https://api.github.com/user/repos?page=2"


@pytest.mark.parametrize(
    "header",
    ["", '<https://api.github.com/x>; rel="last"', '<https://evil.example/x>; rel="next"'],
)
def test_pagination_stops_without_a_next_link_inside_the_api(header):
    assert next_page(header) is None


class Response(io.BytesIO):
    headers: dict[str, str] = {}


def repository(full_name):
    return {"full_name": full_name, "archived": False, "fork": False}


def test_repository_that_cannot_be_configured_does_not_break_the_listing(monkeypatch):
    page = [repository("octo_corp/tool"), repository("acme/shop")]
    monkeypatch.setattr(github, "urlopen", lambda *_, **__: Response(json.dumps(page).encode()))

    assert [str(r.ref) for r in github.list_repositories("dummy")] == ["acme/shop"]


def test_truncated_response_is_an_expected_failure(monkeypatch):
    def urlopen(*_, **__):
        raise IncompleteRead(b"[")

    monkeypatch.setattr(github, "urlopen", urlopen)

    with pytest.raises(StepError):
        github.list_repositories("dummy")
