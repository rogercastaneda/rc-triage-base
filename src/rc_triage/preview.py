"""Dry run: what would be sent, written to files. Calls neither GitHub nor Resend."""

from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from rc_triage.adapters.notification_files import save_state
from rc_triage.adapters.store import write_text
from rc_triage.core.alerts import plan_alerts
from rc_triage.core.config import NotificationConfig
from rc_triage.core.email_message import compose_email
from rc_triage.core.issue_plan import plan_issue
from rc_triage.core.issue_targets import issue_targets
from rc_triage.core.links import CentralLinks
from rc_triage.core.notification_state import STATE_FILE, NotificationState
from rc_triage.core.resend_api import email_payload
from rc_triage.core.snapshot import Snapshot
from rc_triage.models import RepoRef, StepError


@dataclass(frozen=True)
class IssuePreview:
    repo: str  # Where it would be kept.
    path: Path
    title: str
    size: int  # Bytes of the body.


@dataclass(frozen=True)
class EmailPreview:
    subject: str
    paths: tuple[Path, ...]
    state: Path  # What would be remembered after sending it.
    text_size: int
    html_size: int
    payload_size: int


@dataclass(frozen=True)
class Preview:
    issues: tuple[IssuePreview, ...]
    failed: tuple[str, ...]  # Their issue would be left as it is.
    day: date  # Of the email, in the configured time zone.
    email: EmailPreview | None  # None: the email of that day was already sent.


def write_preview(
    snapshot: Snapshot,
    settings: NotificationConfig,
    state: NotificationState | None,
    *,
    day: date,
    links: CentralLinks,
    directory: Path,
) -> Preview:
    """Existing issues are unknown here, so every affected repository shows as a new one."""
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        # Nothing is deleted, and files of an earlier preview must not pass as current.
        raise StepError(f"{directory} debe ser una carpeta vacía o no existir")
    directory.mkdir(parents=True, exist_ok=True)
    targets = issue_targets(snapshot, severity_min=settings.severity_min)
    issues = []
    for target in targets.repositories:
        change = plan_issue(
            target,
            (),
            severity_min=settings.severity_min,
            assignee=settings.assignee,
            links=links,
        ).change
        if change is None:
            continue
        repo = RepoRef.parse(change.repo)
        path = directory / "issues" / f"{repo.owner}__{repo.name}.md"
        body = change.fields["body"]
        write_text(body, path)
        size = len(body.encode("utf-8"))
        issues.append(IssuePreview(change.repo, path, change.fields["title"], size))
    index = [f"{issue.path.name}\t{issue.title}\t{issue.size} bytes" for issue in issues]
    write_text("".join(f"{line}\n" for line in index), directory / "issues.txt")
    email = _email(snapshot, settings, state, day=day, links=links, directory=directory)
    return Preview(tuple(issues), targets.failed, day, email)


def describe(preview: Preview) -> str:
    lines = [
        "Vista previa: no se llamó a GitHub ni a Resend.",
        "",
        f"Issues: {len(preview.issues)}, cada una en su repositorio afectado y escrita con el "
        "token de su dueño. Como no se consultan las que ya existen, todos los repositorios "
        "afectados figuran como una issue nueva y no se sabe cuáles se actualizarían, "
        "reabrirían o cerrarían. Tampoco se comprueba que cada repositorio sea privado y tenga "
        "las issues activadas: en el que no lo cumpla, el flujo no escribe.",
        *(
            f"  {issue.path} ({issue.size} bytes), para {issue.repo}: {issue.title}"
            for issue in preview.issues
        ),
    ]
    if preview.failed:
        lines.append(
            "Su issue quedaría como está porque su análisis falló: "
            f"{', '.join(preview.failed)}."
        )
    lines.append("")
    if (email := preview.email) is None:
        lines.append(
            "Correo: no se enviaría ninguno, porque según el estado el del "
            f"{preview.day.isoformat()} ya se envió y solo sale uno por día."
        )
    else:
        lines += [
            f"Correo: {email.subject}",
            f"  Texto: {email.text_size} bytes. HTML: {email.html_size} bytes. Petición "
            f"completa: {email.payload_size} bytes. Sin los enlaces a cada issue, que aún no "
            "tienen número.",
            *(f"  {path}" for path in email.paths),
            f"  Para ver el correo del día siguiente, usa --state {email.state} "
            f"--date {(preview.day + timedelta(days=1)).isoformat()}",
        ]
    return "\n".join(lines)


def _email(
    snapshot: Snapshot,
    settings: NotificationConfig,
    state: NotificationState | None,
    *,
    day: date,
    links: CentralLinks,
    directory: Path,
) -> EmailPreview | None:
    plan = plan_alerts(snapshot, state, day=day, severity_min=settings.severity_min)
    if not plan.should_send:
        return None
    content = compose_email(
        snapshot, plan, severity_min=settings.severity_min, links=links, issues={}
    )
    headers = (
        f"De: {settings.sender}\nPara: {', '.join(settings.recipients)}\n"
        f"Asunto: {content.subject}\n\n"
    )
    text_path, html_path = directory / "email.txt", directory / "email.html"
    write_text(headers + content.text, text_path)
    write_text(content.html, html_path)
    state_path = directory / STATE_FILE
    save_state(plan.after_send, state_path)
    payload = email_payload(settings.sender, settings.recipients, content)
    return EmailPreview(
        subject=content.subject,
        paths=(text_path, html_path),
        state=state_path,
        text_size=len(content.text.encode("utf-8")),
        html_size=len(content.html.encode("utf-8")),
        payload_size=len(payload),
    )
