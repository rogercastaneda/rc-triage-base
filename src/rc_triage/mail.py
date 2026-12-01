"""Emails the summary of the day, once, and says what to remember afterwards."""

from collections.abc import Callable, Mapping
from datetime import date

from rc_triage.core.alerts import plan_alerts
from rc_triage.core.config import NotificationConfig
from rc_triage.core.email_message import compose_email
from rc_triage.core.links import CentralLinks
from rc_triage.core.notification_state import NotificationState
from rc_triage.core.resend_api import email_payload, idempotency_key
from rc_triage.core.snapshot import Snapshot

Deliver = Callable[[bytes, str], None]  # Payload and idempotency key.
Save = Callable[[NotificationState], None]


def notify_by_email(
    snapshot: Snapshot,
    settings: NotificationConfig,
    previous: NotificationState | None,
    *,
    day: date,
    links: CentralLinks,
    issues: Mapping[str, int],
    deliver: Deliver,
    save: Save,
) -> str:
    """Returns what happened. `save` is called only after `deliver` accepted the email: a skipped
    or failed send leaves the state as it was.
    """
    plan = plan_alerts(snapshot, previous, day=day, severity_min=settings.severity_min)
    if not plan.should_send:
        return f"El correo del {day.isoformat()} ya se envió: no se envió ningún otro."
    content = compose_email(
        snapshot, plan, severity_min=settings.severity_min, links=links, issues=issues
    )
    payload = email_payload(settings.sender, settings.recipients, content)
    deliver(payload, idempotency_key(day))
    save(plan.after_send)
    return f"Correo enviado: {content.subject}"
