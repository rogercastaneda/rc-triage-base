import json
import os
import subprocess
import time
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from rc_triage.core.github_api import (
    API_ROOT,
    is_private,
    next_page,
    retry_delay,
    to_repo_infos,
    usable_token,
)
from rc_triage.models import RepoInfo, RepoRef, StepError

_ATTEMPTS = 3
_MAX_WAIT_SECONDS = 120


def resolve_token(token_env: str) -> str:
    """Environment variable first, then the local gh session. Empty means anonymous access."""
    if token := os.environ.get(token_env, "").strip():
        return token
    try:
        completed = subprocess.run(
            ["gh", "auth", "token", "--hostname", "github.com"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def environment_token(token_env: str) -> str:
    """Unattended mode: only the variable, never the local gh session. Empty means no token."""
    return usable_token(os.environ.get(token_env, ""))


def is_private_repository(repo: RepoRef, token: str) -> bool:
    payload, _ = _get(f"{API_ROOT}repos/{repo}", token)
    return is_private(payload)


def list_repositories(token: str) -> tuple[RepoInfo, ...]:
    """Every repository the token reaches: owned, shared and from organizations."""
    if not token:
        raise StepError("API de GitHub: no hay token disponible")
    url: str | None = (
        f"{API_ROOT}user/repos?affiliation=owner,collaborator,organization_member&per_page=100"
    )
    repositories: list[RepoInfo] = []
    while url:
        page, link = _get(url, token)
        repositories.extend(to_repo_infos(page))
        url = next_page(link)
    return tuple(repositories)


def _get(url: str, token: str) -> tuple[Any, str]:
    request = Request(
        url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "rc-triage"},
    )
    # Unredirected headers are dropped if the server redirects elsewhere.
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    for attempt in range(1, _ATTEMPTS + 1):
        try:
            with urlopen(request, timeout=30) as response:
                return json.load(response), response.headers.get("Link", "")
        except HTTPError as error:
            delay = retry_delay(error.code, error.headers, now=time.time())
            if delay is None or delay > _MAX_WAIT_SECONDS or attempt == _ATTEMPTS:
                raise StepError(_describe(error.code, delay)) from None
            time.sleep(delay)
        except (OSError, ValueError, HTTPException) as error:
            raise StepError(f"API de GitHub: {type(error).__name__}") from None
    raise AssertionError("unreachable")


def _describe(status: int, delay: float | None) -> str:
    if status == 401:
        return "API de GitHub: token inválido o vencido (HTTP 401)"
    if delay is not None:
        return f"API de GitHub: límite de uso, se libera en {int(delay)} segundos"
    return f"API de GitHub: HTTP {status}"
