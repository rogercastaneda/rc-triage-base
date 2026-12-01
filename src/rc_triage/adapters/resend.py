"""Sends one email through the Resend HTTP API."""

import json
import re
import time
from collections.abc import Callable
from urllib.request import Request

from rc_triage.adapters.http import NetworkError, Send, send
from rc_triage.core.resend_api import API_URL, error_name, failure_message, retry_delay
from rc_triage.models import StepError

_ATTEMPTS = 3
_MAX_WAIT_SECONDS = 60
_HEADER_SAFE = re.compile(r"[!-~]+")


def send_email(
    payload: bytes,
    *,
    api_key: str,
    idempotency_key: str,
    send: Send = send,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Returns only when Resend accepted the email. Every attempt is the same request with the
    same key, so repeating one that did arrive does not send it twice.
    """
    if not _HEADER_SAFE.fullmatch(api_key):
        # The value is never quoted.
        raise StepError("la clave de Resend tiene espacios o caracteres no válidos")
    request = Request(
        API_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "rc-triage",  # Resend rejects requests without it.
            "Idempotency-Key": idempotency_key,
        },
        method="POST",
    )
    request.add_unredirected_header("Authorization", f"Bearer {api_key}")
    for attempt in range(1, _ATTEMPTS + 1):
        try:
            response = send(request)
        except NetworkError as error:
            failure, delay = f"API de Resend: {error}", 2.0**attempt
        else:
            if 200 <= response.status < 300:
                _check_accepted(response.body)
                return
            name = error_name(response.body)
            failure = failure_message(response.status, name)
            delay = retry_delay(response.status, name, response.headers, attempt=attempt)
        if delay is None or delay > _MAX_WAIT_SECONDS or attempt == _ATTEMPTS:
            raise StepError(failure)
        sleep(delay)


def _check_accepted(body: bytes) -> None:
    """A success always carries the id of the email: anything else did not come from the API."""
    try:
        accepted = isinstance(json.loads(body)["id"], str)
    except (ValueError, KeyError, TypeError, RecursionError):
        accepted = False
    if not accepted:
        raise StepError("API de Resend: respuesta inesperada")
