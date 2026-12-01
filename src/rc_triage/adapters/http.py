"""One HTTP request that never follows a redirect, for the calls that carry credentials."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from rc_triage.models import StepError

_TIMEOUT_SECONDS = 30


class NetworkError(StepError):
    """No usable response: the server may or may not have received the request."""


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]  # Lowercase names.
    body: bytes


Send = Callable[[Request], Response]


class _NoRedirect(HTTPRedirectHandler):
    # urllib would turn a redirected POST into a GET and read its answer as the result.
    def redirect_request(self, *_) -> None:
        return None


def send(request: Request) -> Response:
    """Every status is returned, redirects included: the caller decides what it means."""
    try:
        try:
            with build_opener(_NoRedirect).open(request, timeout=_TIMEOUT_SECONDS) as response:
                return _response(response.status, response.headers, response.read())
        except HTTPError as error:
            with error:
                return _response(error.code, error.headers, error.read())
    except (OSError, ValueError, HTTPException) as error:
        # Only the type: a message about an invalid header quotes its value.
        raise NetworkError(type(error).__name__) from None


def _response(status: int, headers: Mapping[str, str], body: bytes) -> Response:
    return Response(status, {k.lower(): v for k, v in headers.items()}, body)
