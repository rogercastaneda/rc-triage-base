"""The requests to GitHub and Resend, against a fake server: no network."""

import io
import json
from email.message import Message
from urllib.error import URLError
from urllib.request import HTTPSHandler, Request, build_opener
from urllib.response import addinfourl

import pytest

from rc_triage.adapters import http
from rc_triage.adapters.github_issues import AccessError, GitHubIssues, RateLimitError
from rc_triage.adapters.http import NetworkError, Response
from rc_triage.adapters.resend import send_email
from rc_triage.core.github_api import write_retry_delay
from rc_triage.core.issue_targets import RepositorySettings
from rc_triage.core.resend_api import API_URL
from rc_triage.models import RepoRef, StepError

SECRET = "dummy-secret-value"
ISSUE = {"number": 1, "title": "t", "body": None, "state": "open", "labels": [{"name": "x"}],
         "assignees": [{"login": "me"}]}


class Server:
    """Answers with the queued responses and remembers what it received."""

    def __init__(self, *responses):
        self.responses, self.requests, self.events = list(responses), [], []

    def __call__(self, request):
        self.requests.append(request)
        self.events.append(request.get_method())
        answer = self.responses.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def sleep(self, seconds):
        self.events.append(seconds)


def reply(status=200, body=None, **headers):
    headers = {name.replace("_", "-"): value for name, value in headers.items()}
    return Response(status, headers, json.dumps(body).encode())


def github(server):
    return GitHubIssues(
        RepoRef("me", "central"), SECRET, send=server, sleep=server.sleep, clock=lambda: 1000.0
    )


def shown(error):
    return f"{error.value}{error.value.__cause__}"


def test_issues_are_listed_across_pages_without_pull_requests():
    following = '<https://api.github.com/repositories/1/issues?page=2>; rel="next"'
    server = Server(
        reply(body=[ISSUE, ISSUE | {"number": 2, "pull_request": {}}], link=following),
        reply(body=[ISSUE | {"number": 3, "state": "closed"}]),
    )

    issues = github(server).list_issues()

    assert [(i.number, i.is_open, i.body, i.labels, i.assignees) for i in issues] == [
        (1, True, "", ("x",), ("me",)), (3, False, "", ("x",), ("me",))
    ]
    assert server.requests[0].full_url == (
        "https://api.github.com/repos/me/central/issues?state=all&per_page=100"
    )
    assert server.events == ["GET", "GET"]  # Reading needs no pause.


@pytest.mark.parametrize(
    "link",
    ['<https://other.invalid/issues?page=2>; rel="next"', '<>; rel="next"'],
)
def test_listing_that_cannot_be_completed_is_an_error(link):
    server = Server(reply(body=[ISSUE], link=link))

    with pytest.raises(StepError):
        github(server).list_issues()

    assert len(server.requests) == 1


@pytest.mark.parametrize("body", [{}, [1], ["pull_request"], [None]])
def test_listing_with_an_unexpected_item_is_an_error(body):
    with pytest.raises(StepError, match="respuesta inesperada"):
        github(Server(reply(body=body))).list_issues()


@pytest.mark.parametrize(
    "payload, expected",
    [
        ({"private": True, "visibility": "private", "has_issues": True}, (True, True)),
        ({"private": False, "visibility": "public", "has_issues": True}, (False, True)),
        ({"private": True, "visibility": "internal", "has_issues": True}, (False, True)),
        ({"has_issues": True}, (False, True)),
        ({"private": True, "has_issues": False}, (True, False)),
        ({"private": True}, (True, False)),
    ],
)
def test_settings_of_the_repository(payload, expected):
    server = Server(reply(body=payload))

    assert github(server).settings() == RepositorySettings(*expected)
    assert server.requests[0].full_url == "https://api.github.com/repos/me/central"
    assert server.events == ["GET"]


@pytest.mark.parametrize("body", [None, [], "x"])
def test_unexpected_settings_are_an_error(body):
    with pytest.raises(StepError, match="respuesta inesperada"):
        github(Server(reply(body=body))).settings()


@pytest.mark.parametrize(
    "status, denied",
    [(401, True), (403, True), (404, True), (301, False), (410, False), (422, False),
     (500, False)],
)
def test_refused_access_is_told_apart_from_other_errors(status, denied):
    with pytest.raises(StepError) as error:
        github(Server(reply(status, {"message": "x"}))).list_issues()

    assert isinstance(error.value, AccessError) is denied


def test_every_write_waits_before_it():
    server = Server(reply(201, ISSUE), reply(200, ISSUE))
    client = github(server)

    client.create({"title": "t"})
    client.update(1, {"state": "closed"})

    assert server.events == [1.0, "POST", 1.0, "PATCH"]
    assert server.requests[1].full_url.endswith("/repos/me/central/issues/1")
    assert json.loads(server.requests[1].data) == {"state": "closed"}


def test_token_travels_only_in_a_header_that_redirects_drop():
    server = Server(reply(201, ISSUE))

    github(server).create({"title": "t"})

    request = server.requests[0]
    assert request.unredirected_hdrs["Authorization"] == f"Bearer {SECRET}"
    assert "Authorization" not in request.headers
    assert SECRET not in request.full_url + request.data.decode()


@pytest.mark.parametrize(
    "limited, waited",
    [
        (reply(403, {"message": "x"}, retry_after="30"), 30),
        (reply(403, {"message": "x"}, x_ratelimit_remaining="0", x_ratelimit_reset="1009"), 10),
        (reply(403, {"message": "You have exceeded a secondary rate limit."}), 60),
        (reply(429, {"message": "x"}), 60),
    ],
)
def test_rate_limited_write_waits_what_github_asks_and_repeats(limited, waited):
    server = Server(limited, reply(201, ISSUE))

    github(server).create({"title": "t"})

    assert server.events == [1.0, "POST", waited, 1.0, "POST"]


def test_secondary_limit_waits_longer_each_time_and_then_gives_up():
    limit = reply(403, {"message": "You have exceeded a secondary rate limit."})
    server = Server(limit, limit, limit)

    with pytest.raises(RateLimitError):
        github(server).create({"title": "t"})

    assert server.events == [1.0, "POST", 60, 1.0, "POST", 120, 1.0, "POST"]


def test_wait_that_is_too_long_is_not_attempted():
    server = Server(reply(403, {}, retry_after="3600"))

    with pytest.raises(RateLimitError):
        github(server).update(1, {})

    assert server.events == [1.0, "PATCH"]


@pytest.mark.parametrize("status", [301, 307, 403, 404, 410, 422, 500])
def test_other_errors_are_not_repeated(status):
    server = Server(reply(status, {"message": f"nope {SECRET}"}))

    with pytest.raises(StepError, match=f"HTTP {status}") as error:
        github(server).create({"title": "t"})

    assert not isinstance(error.value, RateLimitError)
    assert len(server.requests) == 1 and SECRET not in shown(error)


def test_creation_whose_answer_was_lost_is_not_repeated():
    server = Server(NetworkError("TimeoutError"))

    with pytest.raises(StepError, match="TimeoutError"):
        github(server).create({"title": "t"})

    assert len(server.requests) == 1


@pytest.mark.parametrize("body", [None, {}, [1], {"number": "x"}])
def test_unexpected_answer_is_an_error(body):
    with pytest.raises(StepError, match="respuesta inesperada"):
        github(Server(reply(201, body))).create({"title": "t"})


@pytest.mark.parametrize("found, expected", [(200, ["GET"]), (404, ["GET", 1.0, "POST"])])
def test_label_is_created_only_when_missing(found, expected):
    server = Server(reply(found, {}), reply(201, {}))

    github(server).ensure_label("rc-triage", color="b60205", description="d")

    assert server.events == expected


def test_label_created_in_between_is_fine():
    server = Server(reply(404, {}), reply(422, {}))

    github(server).ensure_label("rc-triage", color="b60205", description="d")


@pytest.mark.parametrize(
    "status, headers, message, expected",
    [
        (403, {}, "Resource not accessible by integration", None),
        (403, {"x-ratelimit-remaining": "12"}, "abuse detection mechanism", 60),
        (404, {"retry-after": "1"}, "rate limit", None),
        (429, {"Retry-After": "7"}, "", 7),
    ],
)
def test_write_retry_delay(status, headers, message, expected):
    assert write_retry_delay(status, headers, message, attempt=1, now=0) == expected


def resend(server, **options):
    send_email(
        b'{"x": 1}', **{"api_key": SECRET, "idempotency_key": "rc-triage/k"} | options,
        send=server, sleep=server.sleep,
    )


def test_email_request():
    server = Server(reply(200, {"id": "abc"}))

    resend(server)

    (request,) = server.requests
    assert (request.full_url, request.get_method()) == (API_URL, "POST")
    assert request.data == b'{"x": 1}'
    assert request.unredirected_hdrs["Authorization"] == f"Bearer {SECRET}"
    sent = {name.lower(): value for name, value in request.headers.items()}
    assert sent == {"content-type": "application/json", "user-agent": "rc-triage",
                    "idempotency-key": "rc-triage/k"}
    assert SECRET not in request.full_url + request.data.decode()


@pytest.mark.parametrize(
    "failure",
    [
        NetworkError("TimeoutError"),
        reply(500, {"name": "application_error"}),
        reply(503, None),
        reply(429, {"name": "rate_limit_exceeded"}),
        reply(409, {"name": "concurrent_idempotent_requests"}),
    ],
)
def test_retry_repeats_the_same_request_with_the_same_key(failure):
    server = Server(failure, reply(200, {"id": "abc"}))

    resend(server)

    first, second = server.requests
    assert (first.data, first.headers) == (second.data, second.headers)
    assert server.events == ["POST", 2.0, "POST"]


def test_retry_after_is_honoured():
    server = Server(
        reply(429, {"name": "rate_limit_exceeded"}, retry_after="9"), reply(200, {"id": "a"})
    )

    resend(server)

    assert server.events == ["POST", 9.0, "POST"]


@pytest.mark.parametrize(
    "answer, shown_name",
    [
        (reply(401, {"name": "validation_error", "message": SECRET}), "validation_error"),
        (reply(403, {"name": "validation_error"}), "validation_error"),
        (reply(409, {"name": "invalid_idempotent_request"}), "invalid_idempotent_request"),
        (reply(422, {"name": "missing_required_field"}), "missing_required_field"),
        (reply(429, {"name": "daily_quota_exceeded"}), "daily_quota_exceeded"),
        (reply(429, {"name": "rate_limit_exceeded"}, retry_after="999"), "rate_limit"),
        (reply(400, {"name": f"Bearer {SECRET}"}), "HTTP 400"),
        (reply(302, None, location="https://example.invalid"), "HTTP 302"),
    ],
)
def test_rejected_email_fails_without_retrying_or_showing_the_key(answer, shown_name):
    server = Server(answer)

    with pytest.raises(StepError, match=shown_name) as error:
        resend(server)

    assert len(server.requests) == 1 and SECRET not in shown(error)


def test_second_different_email_of_the_day_is_explained_and_not_retried():
    server = Server(reply(409, {"name": "invalid_idempotent_request", "message": SECRET}))

    with pytest.raises(StepError) as error:
        resend(server)

    assert str(error.value) == (
        "API de Resend: HTTP 409 (invalid_idempotent_request). Resend ya recibió un correo "
        "distinto con la clave de hoy, así que no se envió nada"
    )
    assert len(server.requests) == 1


@pytest.mark.parametrize(
    "status, name",
    [(409, "other_conflict"), (409, ""), (400, "invalid_idempotent_request")],
)
def test_only_that_conflict_speaks_of_todays_key(status, name):
    with pytest.raises(StepError) as error:
        resend(Server(reply(status, {"name": name})))

    assert "clave de hoy" not in str(error.value)


def test_network_failure_that_persists_names_the_service():
    server = Server(*[NetworkError("TimeoutError")] * 3)

    with pytest.raises(StepError, match="^API de Resend: TimeoutError$"):
        resend(server)


def test_email_gives_up_after_a_few_attempts():
    server = Server(*[reply(500, None)] * 3)

    with pytest.raises(StepError, match="HTTP 500"):
        resend(server)

    assert len(server.requests) == 3


@pytest.mark.parametrize("body", [None, {}, {"id": 1}, [1]])
def test_success_without_an_email_id_is_not_a_success(body):
    with pytest.raises(StepError, match="respuesta inesperada"):
        resend(Server(reply(200, body)))


@pytest.mark.parametrize("key", ["", "re_a\nb", "re a", "re_ñ"])
def test_key_that_cannot_go_in_a_header_is_rejected_without_showing_it(key):
    server = Server()

    with pytest.raises(StepError) as error:
        resend(server, api_key=key)

    assert not server.requests and (not key or key not in shown(error))


class FakeHTTPS(HTTPSHandler):
    """Replaces the connection, so that the real handling of redirects runs."""

    def __init__(self, status, location="https://other.invalid/"):
        super().__init__()
        self.status, self.location, self.seen = status, location, []

    def https_open(self, request):
        self.seen.append(request.full_url)
        headers = Message()
        headers["Location"] = self.location
        response = addinfourl(io.BytesIO(b"moved"), headers, request.full_url, self.status)
        response.msg = "Moved"
        return response


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_no_redirect_is_followed(monkeypatch, status, method):
    server = FakeHTTPS(status)
    monkeypatch.setattr(http, "build_opener", lambda *handlers: build_opener(server, *handlers))
    request = Request("https://api.invalid/x", method=method, data=None)
    request.add_unredirected_header("Authorization", f"Bearer {SECRET}")

    response = http.send(request)

    assert response.status == status and response.body == b"moved"
    assert server.seen == ["https://api.invalid/x"]


@pytest.mark.parametrize(
    "failure", [URLError("down"), TimeoutError(), ValueError(f"Invalid header value {SECRET}")]
)
def test_network_problem_names_only_its_type(monkeypatch, failure):
    class Broken:
        def open(self, *_, **__):
            raise failure

    monkeypatch.setattr(http, "build_opener", lambda *_: Broken())

    with pytest.raises(NetworkError) as error:
        http.send(Request("https://api.invalid/x"))

    assert str(error.value) == type(failure).__name__
