"""The issues of one repository through the GitHub API, one request at a time."""

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote
from urllib.request import Request

from rc_triage.adapters.http import NetworkError, Response, Send, send
from rc_triage.core.github_api import API_ROOT, is_private, next_page, write_retry_delay
from rc_triage.core.issue_plan import ExistingIssue
from rc_triage.core.issue_targets import RepositorySettings
from rc_triage.models import RepoRef, StepError

_ATTEMPTS = 3
_MAX_WAIT_SECONDS = 120
# GitHub asks for at least a second between requests that create or change content.
_PAUSE_SECONDS = 1.0
# Rejected token, missing permission or repository out of its reach.
_ACCESS_STATUSES = (401, 403, 404)


class RateLimitError(StepError):
    """Further requests with this token would be rejected too, and insisting may get it banned."""


class AccessError(StepError):
    """GitHub does not let this token do that here."""


@dataclass(frozen=True)
class GitHubIssues:
    repo: RepoRef
    token: str
    send: Send = send
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.time

    def settings(self) -> RepositorySettings:
        payload = _decode(self._call("GET", self._root, step="consultar el repositorio"))
        if not isinstance(payload, dict):
            raise _unexpected()
        return RepositorySettings(is_private(payload), payload.get("has_issues") is True)

    def list_issues(self) -> tuple[ExistingIssue, ...]:
        """All of them, open and closed, or an error: a partial list could lead to a duplicate.
        Pull requests come in the same listing.
        """
        url: str | None = f"{self._root}/issues?state=all&per_page=100"
        issues: list[ExistingIssue] = []
        while url:
            response = self._call("GET", url, step="listar las issues")
            page = _decode(response)
            if not isinstance(page, list):
                raise _unexpected()
            issues.extend(_issue(item) for item in page if not _is_pull_request(item))
            link = response.headers.get("link", "")
            url = next_page(link)
            if url is None and 'rel="next"' in link:
                raise _unexpected()
        return tuple(issues)

    def ensure_label(self, name: str, *, color: str, description: str) -> None:
        url = f"{self._root}/labels/{quote(name, safe='')}"
        found = self._call("GET", url, step="consultar la etiqueta", expected=(404,))
        if found.status != 404:
            return
        label = {"name": name, "color": color, "description": description}
        # 422: it was created in between.
        self._call(
            "POST", f"{self._root}/labels", label, step="crear la etiqueta", expected=(422,)
        )

    def create(self, fields: Mapping[str, Any]) -> ExistingIssue:
        url = f"{self._root}/issues"
        return _issue(_decode(self._call("POST", url, fields, step="crear la issue")))

    def update(self, number: int, fields: Mapping[str, Any]) -> ExistingIssue:
        url = f"{self._root}/issues/{number}"
        return _issue(_decode(self._call("PATCH", url, fields, step="actualizar la issue")))

    @property
    def _root(self) -> str:
        return f"{API_ROOT}repos/{self.repo}"

    def _call(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None = None,
        *,
        step: str,
        expected: tuple[int, ...] = (),
    ) -> Response:
        """Repeats a request only when GitHub rejected it for a rate limit. A creation whose
        answer was lost is not repeated: the next run finds the issue if it exists.
        """
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "rc-triage",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, headers=headers, method=method)
        request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        for attempt in range(1, _ATTEMPTS + 1):
            if method != "GET":
                self.sleep(_PAUSE_SECONDS)
            try:
                response = self.send(request)
            except NetworkError as error:
                raise StepError(f"API de GitHub: {error} al {step}") from None
            if 200 <= response.status < 300 or response.status in expected:
                return response
            delay = write_retry_delay(
                response.status,
                response.headers,
                response.body.decode("utf-8", errors="replace"),
                attempt=attempt,
                now=self.clock(),
            )
            if delay is None:
                kind = AccessError if response.status in _ACCESS_STATUSES else StepError
                raise kind(f"API de GitHub: HTTP {response.status} al {step}")
            if attempt == _ATTEMPTS or delay > _MAX_WAIT_SECONDS:
                raise RateLimitError(
                    f"API de GitHub: límite de uso (HTTP {response.status}) al {step}; "
                    "lo pendiente queda para la siguiente ejecución"
                )
            self.sleep(delay)
        raise AssertionError("unreachable")


def _decode(response: Response) -> Any:
    try:
        return json.loads(response.body)
    except (ValueError, RecursionError):
        raise _unexpected() from None


def _is_pull_request(item: Any) -> bool:
    return isinstance(item, dict) and "pull_request" in item


def _issue(payload: Any) -> ExistingIssue:
    try:
        return ExistingIssue(
            number=int(payload["number"]),
            title=payload["title"],
            body=payload["body"] or "",
            is_open=payload["state"] == "open",
            labels=tuple(label["name"] for label in payload["labels"]),
            assignees=tuple(user["login"] for user in payload["assignees"]),
        )
    except (KeyError, TypeError, ValueError):
        raise _unexpected() from None


def _unexpected() -> StepError:
    return StepError("API de GitHub: respuesta inesperada")
