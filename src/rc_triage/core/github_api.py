import re
from collections.abc import Mapping, Sequence
from typing import Any

from rc_triage.models import RepoInfo, RepoRef

API_ROOT = "https://api.github.com/"
_NEXT_LINK = re.compile(r'<(?P<url>[^>]+)>;\s*rel="next"')
_SECONDARY_LIMIT_SECONDS = 60
# Value of a secret that exists but has not been filled in yet.
_PLACEHOLDER_TOKEN = "PENDIENTE"


def usable_token(value: str) -> str:
    """Empty when the value cannot be a token."""
    token = value.strip()
    return "" if token.upper() == _PLACEHOLDER_TOKEN else token


def is_private(repository: Mapping[str, Any]) -> bool:
    """Anything but an explicit private repository is treated as visible to others."""
    return (
        repository.get("private") is True
        and repository.get("visibility", "private") == "private"
    )


def retry_delay(status: int, headers: Mapping[str, str], *, now: float) -> float | None:
    """Seconds to wait when the response is a rate limit, None when retrying is pointless."""
    if status not in (403, 429):
        return None
    lowered = {key.lower(): value for key, value in headers.items()}
    if retry_after := lowered.get("retry-after", ""):
        return float(retry_after) if retry_after.isdigit() else _SECONDARY_LIMIT_SECONDS
    if lowered.get("x-ratelimit-remaining") == "0":
        return max(float(lowered.get("x-ratelimit-reset", now)) - now, 0) + 1
    return _SECONDARY_LIMIT_SECONDS if status == 429 else None


def write_retry_delay(
    status: int, headers: Mapping[str, str], message: str, *, attempt: int, now: float
) -> float | None:
    """Like retry_delay, and also recognizes a secondary limit that comes without headers: the
    documented wait is at least a minute, growing on each failure.
    """
    delay = retry_delay(status, headers, now=now)
    lowered = {key.lower(): value for key, value in headers.items()}
    if lowered.get("retry-after") or lowered.get("x-ratelimit-remaining") == "0":
        return delay
    text = message.lower()
    limited = status == 429 or (status == 403 and ("rate limit" in text or "abuse" in text))
    return _SECONDARY_LIMIT_SECONDS * 2.0 ** (attempt - 1) if limited else None


def next_page(link_header: str) -> str | None:
    """Only follows pagination inside the API, so the token never leaves it."""
    match = _NEXT_LINK.search(link_header)
    return match["url"] if match and match["url"].startswith(API_ROOT) else None


def to_repo_infos(page: Sequence[Mapping[str, Any]]) -> tuple[RepoInfo, ...]:
    return tuple(info for info in map(_repo_info, page) if info is not None)


def _repo_info(payload: Mapping[str, Any]) -> RepoInfo | None:
    try:
        ref = RepoRef.parse(payload["full_name"])
    except ValueError:
        # Configured owners follow the same pattern, so this repository could never be selected.
        return None
    return RepoInfo(ref=ref, archived=payload["archived"], fork=payload["fork"])
