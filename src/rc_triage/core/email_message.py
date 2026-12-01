"""The daily email: what failed, what each repository has pending and where to read the rest.

Its only volatile datum is the day: building it again the same day from the same results must
give the same request, which Resend then recognizes.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from rc_triage.core.alerts import AlertPlan, failing_repositories
from rc_triage.core.email_rows import RepositoryRow, display_name, repository_rows
from rc_triage.core.escaping import escape_html, html_link, single_line
from rc_triage.core.links import CentralLinks
from rc_triage.core.snapshot import Snapshot
from rc_triage.core.wording import counted
from rc_triage.models import ScanStatus, Severity

_MAX_REASON = 200
_INCOMPLETE = (ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE)
_ALERT_COLOR = "#b60205"


@dataclass(frozen=True)
class EmailContent:
    subject: str
    text: str
    html: str


@dataclass(frozen=True)
class _Failure:
    repo: str
    reason: str
    new: bool

    @property
    def name(self) -> str:
        label = display_name(self.repo)
        return f"{label} [nuevo]" if self.new else label


@dataclass(frozen=True)
class _Message:
    """The same sentences for both formats. They are plain text: each renderer escapes them."""

    heading: str
    definition: str
    failures: tuple[_Failure, ...]
    totals: str
    cleared: str  # Resolved findings of repositories that the table leaves out.
    table: tuple[RepositoryRow, ...]  # Only the repositories with pending findings.
    incomplete: str
    initial: bool


def compose_email(
    snapshot: Snapshot,
    plan: AlertPlan,
    *,
    severity_min: Severity,
    links: CentralLinks,
    issues: Mapping[str, int],
) -> EmailContent:
    """`issues` maps a lowercase repository name to the number of the issue it keeps."""
    rows = repository_rows(snapshot, plan, severity_min=severity_min, issues=issues)
    failures = _failures(snapshot, plan)
    heading = "Primer resumen diario" if plan.initial else "Resumen diario"
    message = _Message(
        heading=f"{heading} de las dependencias de tus repositorios, {plan.day.isoformat()}",
        definition=(
            "Un hallazgo queda pendiente cuando afecta a una dependencia de producción, tiene "
            f"severidad {severity_min.name} o superior y tiene corrección disponible; un paquete "
            "que solo tiene una versión más nueva no cuenta."
        ),
        failures=failures,
        totals=_totals(rows, plan),
        cleared=_cleared(rows),
        table=tuple(r for r in rows if r.pending),
        incomplete=_incomplete(rows),
        initial=plan.initial,
    )
    return EmailContent(
        _subject(plan, rows, failures), _text(message, links), _html(message, links)
    )


def _failures(snapshot: Snapshot, plan: AlertPlan) -> tuple[_Failure, ...]:
    failures = (
        _Failure(
            repo=r.repo,
            reason=single_line(r.error)[:_MAX_REASON] or "sin motivo registrado",
            new=r.repo.lower() in plan.new_failures,
        )
        for r in failing_repositories(snapshot)
    )
    return tuple(sorted(failures, key=lambda f: (not f.new, f.repo.lower())))


def _all_up_to_date(rows: tuple[RepositoryRow, ...]) -> bool:
    """A run without repositories says nothing, so it is not up to date either."""
    return bool(rows) and all(r.up_to_date for r in rows)


def _to_update(rows: tuple[RepositoryRow, ...]) -> str:
    amount = sum(bool(r.pending) for r in rows)
    return counted(amount, "repositorio por actualizar", "repositorios por actualizar")


def _totals(rows: tuple[RepositoryRow, ...], plan: AlertPlan) -> str:
    pending = sum(r.pending for r in rows)
    if not rows:
        sentences = [
            "No se analizó ningún repositorio: este correo no dice nada sobre tus dependencias."
        ]
    elif pending:
        findings = counted(pending, "hallazgo pendiente", "hallazgos pendientes")
        sentences = [f"{_to_update(rows)}, con {findings}."]
    elif _all_up_to_date(rows):
        sentences = [
            "Todo al día: todos los repositorios se analizaron por completo y ninguno tiene "
            "hallazgos pendientes."
        ]
    else:
        sentences = [
            "No hay hallazgos pendientes en lo que se pudo analizar, pero no todo se analizó "
            "por completo."
        ]
    if not plan.initial:
        sentences.append(
            f"Desde el último correo: nuevos: {len(plan.new_findings)}, resueltos: "
            f"{len(plan.resolved)}."
        )
    if dropped := len(plan.no_longer_actionable):
        sentences.append(f"Ya no accionables: {dropped}.")
    if carried := sum(r.not_updated for r in rows):
        sentences.append(f"Sin actualizar, vistos en un análisis anterior: {carried}.")
    return " ".join(sentences)


def _cleared(rows: tuple[RepositoryRow, ...]) -> str:
    """A repository that resolved findings and has nothing pending is still named."""
    named = "; ".join(
        f"{r.name}: {r.resolved_text}" for r in rows if r.resolved.count and not r.pending
    )
    return f"Resueltos en repositorios sin pendientes: {named}." if named else ""


def _incomplete(rows: tuple[RepositoryRow, ...]) -> str:
    amount = sum(r.status in _INCOMPLETE for r in rows)
    if not amount:
        return ""
    return (
        f"Repositorios parciales o sin cobertura: {amount}. Que no figuren hallazgos no "
        "significa que estén limpios."
    )


def _subject(
    plan: AlertPlan, rows: tuple[RepositoryRow, ...], failures: tuple[_Failure, ...]
) -> str:
    if not rows:
        parts = ["ningún repositorio analizado"]
    elif _all_up_to_date(rows):
        parts = ["todo al día"]
    else:
        parts = [_to_update(rows)]
        incomplete = sum(r.status in _INCOMPLETE for r in rows)
        # With nothing pending, a bare zero would read as if everything were up to date.
        if incomplete and not any(r.pending for r in rows):
            parts.append(f"{incomplete} sin análisis completo")
    counts = (
        (len(plan.new_findings), "hallazgo nuevo", "hallazgos nuevos"),
        (len(plan.resolved), "resuelto", "resueltos"),
        (len(failures), "fallo", "fallos"),
    )
    parts += [counted(amount, one, many) for amount, one, many in counts if amount]
    return f"rc-triage {plan.day.isoformat()}: {', '.join(parts)}"


def _footer(links: CentralLinks) -> tuple[tuple[str, str], ...]:
    return (
        ("Reporte completo", links.report),
        ("Archivos publicados", links.published),
    )


def _columns(row: RepositoryRow, *, initial: bool) -> tuple[tuple[str, str], ...]:
    """Without an earlier email there is nothing to call new or resolved."""
    columns = (("Estado", row.status_text), ("Pendientes", row.pending_text))
    if initial:
        return columns
    return (*columns, ("Nuevos", row.new_text), ("Resueltos", row.resolved_text))


def _text(message: _Message, links: CentralLinks) -> str:
    lines = [message.heading, "", message.definition]
    if message.failures:
        lines += ["", f"Fallos ({len(message.failures)}):"]
        lines += [f"- {f.name}: {f.reason}" for f in message.failures]
    lines += ["", message.totals]
    if message.cleared:
        lines += ["", message.cleared]
    if message.table:
        lines.append("")
    for row in message.table:
        (_, status), *amounts = _columns(row, initial=message.initial)
        details = " ".join(f"{label}: {value}." for label, value in amounts)
        lines.append(f"- {row.name}: {status}. {details}")
        if row.issue:
            lines.append(f"  Issue: {row.issue}")
    if message.incomplete:
        lines += ["", message.incomplete]
    lines += ["", *(f"{label}: {url}" for label, url in _footer(links))]
    return "\n".join(lines) + "\n"


def _html(message: _Message, links: CentralLinks) -> str:
    parts = [
        '<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"></head>'
        '<body style="font-family:sans-serif">',
        f"<h2>{escape_html(message.heading)}</h2>",
        f"<p>{escape_html(message.definition)}</p>",
    ]
    if message.failures:
        items = "".join(
            f"<li><strong>{escape_html(f.name)}</strong>: {escape_html(f.reason)}</li>"
            for f in message.failures
        )
        parts.append(
            f'<h3 style="color:{_ALERT_COLOR}">Fallos ({len(message.failures)})</h3>'
            f"<ul>{items}</ul>"
        )
    parts.append(f"<p>{escape_html(message.totals)}</p>")
    if message.cleared:
        parts.append(f"<p>{escape_html(message.cleared)}</p>")
    if message.table:
        columns = _columns(message.table[0], initial=message.initial)
        headers = ("Repositorio", *(label for label, _ in columns))
        parts.append(
            '<table border="1" cellpadding="6" style="border-collapse:collapse">'
            f"{_html_row('th', map(escape_html, headers))}"
        )
        for row in message.table:
            values = (value for _, value in _columns(row, initial=message.initial))
            # The repository name links to its issue.
            cells = (html_link(row.name, row.issue), *map(escape_html, values))
            parts.append(_html_row("td", cells))
        parts.append("</table>")
    if message.incomplete:
        parts.append(f"<p>{escape_html(message.incomplete)}</p>")
    anchors = " · ".join(html_link(label, url) for label, url in _footer(links))
    parts.append(f"<p>{anchors}</p></body></html>")
    return "\n".join(parts) + "\n"


def _html_row(tag: str, cells) -> str:
    return "<tr>" + "".join(f"<{tag}>{cell}</{tag}>" for cell in cells) + "</tr>"
