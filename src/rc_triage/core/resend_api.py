"""Requests to the Resend email API.

Resend keeps an Idempotency-Key for 24 hours: the same key with the same body returns the first
response without sending again, and with a different body it is rejected (HTTP 409).
"""

import json
import re
from collections.abc import Mapping, Sequence
from datetime import date

from rc_triage.core.email_message import EmailContent

API_URL = "https://api.resend.com/emails"
_ERROR_NAME = re.compile(r"[a-z0-9_]{1,64}")
_IN_PROGRESS = "concurrent_idempotent_requests"
_KEY_REUSED = "invalid_idempotent_request"
# Other 429 names are quotas: waiting a few seconds does not help.
_RATE_LIMIT = "rate_limit_exceeded"


def email_payload(sender: str, recipients: Sequence[str], content: EmailContent) -> bytes:
    """Deterministic: the same email gives the same bytes, and so the same key."""
    body = {
        "from": sender,
        "to": list(recipients),
        "subject": content.subject,
        "text": content.text,
        "html": content.html,
    }
    return json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")


def idempotency_key(day: date) -> str:
    """One key per day, whatever the email says: Resend itself rejects a second, different one
    if the state of the first could not be saved.
    """
    return f"rc-triage/daily/{day.isoformat()}"


def error_name(body: bytes) -> str:
    """Only the identifier of the error: the rest of the response is not shown anywhere."""
    try:
        name = json.loads(body)["name"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return ""
    return name if isinstance(name, str) and _ERROR_NAME.fullmatch(name) else ""


def failure_message(status: int, name: str) -> str:
    message = f"API de Resend: HTTP {status}{f' ({name})' if name else ''}"
    if status == 409 and name == _KEY_REUSED:
        message += (
            ". Resend ya recibió un correo distinto con la clave de hoy, así que no se envió "
            "nada"
        )
    return message


def retry_delay(status: int, name: str, headers: Mapping[str, str], *, attempt: int) -> float | None:
    """Seconds to wait before sending the same request again, None when it is pointless."""
    retriable = (
        status >= 500
        or (status == 429 and name == _RATE_LIMIT)
        or (status == 409 and name == _IN_PROGRESS)
    )
    if not retriable:
        return None
    after = headers.get("retry-after", "")
    return float(after) if after.isdigit() else 2.0**attempt
