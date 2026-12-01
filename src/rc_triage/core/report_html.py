import base64
import hashlib
from collections.abc import Iterable, Sequence

from rc_triage.core import wording
from rc_triage.core.escaping import escape_html, html_link
from rc_triage.core.html_assets import SCRIPT, STYLE
from rc_triage.core.report import SEVERITIES, Report, is_listed
from rc_triage.core.tally import RepositoryTally
from rc_triage.models import Finding, ScanStatus, Severity, TrackedFinding

_STATUS_ICONS = {
    ScanStatus.OK: "✓",
    ScanStatus.PARTIAL: "!",
    ScanStatus.NO_COVERAGE: "?",
    ScanStatus.FAILED: "×",
}
_SEVERITY_HEADERS = tuple(s.name for s in SEVERITIES)
_FINDING_HEADERS = (
    "Severidad", "Repositorio", "Paquete", "Instalada", "Corregida", "Vulnerabilidad",
    "Archivo", "Marca",
)
_SCRIPT_HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
# Nothing external can load, and no script but this one can run.
_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; "
    f"script-src 'sha256-{_SCRIPT_HASH}'; base-uri 'none'; form-action 'none'"
)


def to_html(report: Report) -> str:
    body = (
        *_header(report),
        *_attention(report),
        *_notices(report),
        *_totals(report),
        *_most_affected(report),
        *_findings(report),
        *_resolved(report),
        *_removed(report),
        *_repositories(report),
    )
    return "\n".join(
        (
            "<!doctype html>",
            '<html lang="es">',
            "<head>",
            '<meta charset="utf-8">',
            f'<meta http-equiv="Content-Security-Policy" content="{_POLICY}">',
            '<meta name="referrer" content="no-referrer">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{wording.TITLE}</title>",
            f"<style>{STYLE}</style>",
            "</head>",
            "<body>",
            "<main>",
            *body,
            "</main>",
            f"<script>{SCRIPT}</script>",
            "</body>",
            "</html>",
            "",
        )
    )


def _header(report: Report) -> list[str]:
    return [
        f"<h1>{wording.TITLE}</h1>",
        _paragraph(wording.generated(report), "soft"),
        _paragraph(wording.comparison(report)),
        _paragraph(wording.threshold(report)),
    ]


def _attention(report: Report) -> list[str]:
    calm = " calm" if wording.all_complete(report) else ""
    lines = [
        f'<section class="attention{calm}" id="attention">',
        f"<h2>{wording.attention_heading(report)}</h2>",
        f"<p><strong>{escape_html(wording.attention(report))}</strong></p>",
    ]
    if report.incomplete:
        rows = (
            _row(
                (
                    _cell(escape_html(t.result.repo)),
                    _cell(_status(t.result.status)),
                    _long(escape_html(wording.repository_note(t))),
                    _number(str(t.not_updated)),
                )
            )
            for t in report.incomplete
        )
        headers = ("Repositorio", "Estado", "Motivo", "Hallazgos sin actualizar")
        lines += _table(headers, rows)
    return [*lines, "</section>"]


def _notices(report: Report) -> list[str]:
    if not report.notices:
        return []
    rows = (
        _row((_cell(escape_html(n.repo)), _long(escape_html(n.reason)))) for n in report.notices
    )
    return ["<h2>Avisos</h2>", *_table(("Repositorio o patrón", "Aviso"), rows)]


def _totals(report: Report) -> list[str]:
    lines = ["<h2>Totales por severidad</h2>"]
    for dev, label in ((False, "Producción"), (True, "Desarrollo")):
        totals = report.totals(dev=dev)
        heading = f"{label}: {wording.total_cell(totals.total(), report)}"
        lines += [f"<h3>{heading}</h3>", '<div class="tiles">']
        lines += [
            _tile(s, wording.total_cell(totals[s], report), report.severity_min)
            for s in SEVERITIES
        ]
        lines.append("</div>")
    if note := wording.totals_note(report):
        lines.append(_paragraph(note, "soft"))
    return lines


def _tile(severity: Severity, value: str, severity_min: Severity) -> str:
    listed = is_listed(severity, severity_min)
    hidden = "" if listed else '<span class="sub">oculto en listas</span>'
    return (
        f'<div class="tile">{_severity(severity)}'
        f'<span class="value">{value}</span>{hidden}</div>'
    )


def _most_affected(report: Report) -> list[str]:
    heading = "<h2>Repositorios más afectados</h2>"
    if not report.most_affected:
        message = "Ningún repositorio tiene hallazgos registrados. " + wording.ZERO_NOTE
        return [heading, _paragraph(message)]
    rows = (
        _row(
            (
                _cell(escape_html(t.result.repo)),
                _cell(_status(t.result.status)),
                *_severity_cells(t),
                _number(wording.count_cell(t.development, t.result.status)),
            )
        )
        for t in report.most_affected
    )
    headers = ("Repositorio", "Estado", *_SEVERITY_HEADERS, "Desarrollo")
    note = f"{wording.MOST_AFFECTED_NOTE} {wording.ZERO_NOTE}"
    return [heading, _paragraph(note, "soft"), *_table(headers, rows)]


def _findings(report: Report) -> list[str]:
    lines = [
        "<h2>Hallazgos</h2>",
        _paragraph("Primero producción y, en cada entorno, los que tienen corrección.", "soft"),
        *_filters(report),
        '<p class="warn" id="f-note" hidden></p>',
        '<p class="soft" id="f-count" aria-live="polite"></p>',
        '<div class="scroll">',
        '<table id="findings">',
        _head(_FINDING_HEADERS),
    ]
    for dev, key in ((False, "production"), (True, "development")):
        listed = report.listed(dev=dev)
        title = wording.environment(dev).capitalize()
        empty_hidden = " hidden" if listed else ""
        # With rows on the page, an empty group can only come from the filters.
        empty = (
            "Ningún hallazgo coincide con el filtro. No significa que esté limpio."
            if listed
            else wording.empty_findings(report, dev=dev)
        )
        lines += [
            f'<tbody data-env="{key}">',
            f'<tr class="group"><th colspan="{len(_FINDING_HEADERS)}">{title} '
            f'(<span class="group-count">{len(listed)}</span>), ocultos por el umbral: '
            f"{report.hidden(dev=dev)}</th></tr>",
            *map(_finding_row, listed),
            f'<tr class="empty"{empty_hidden}><td colspan="{len(_FINDING_HEADERS)}">'
            f"{escape_html(empty)}</td></tr>",
            "</tbody>",
        ]
    return [*lines, "</table>", "</div>"]


def _filters(report: Report) -> list[str]:
    """Hidden until the script runs: without it every finding stays visible."""
    severities = (s for s in SEVERITIES if is_listed(s, report.severity_min))
    repositories = sorted(report.repositories, key=lambda t: t.result.repo.lower())
    new_disabled = " disabled" if report.baseline else ""
    return [
        '<div class="filters" hidden>',
        '<label>Severidad <select id="f-severity"><option value="">Todas</option>',
        *(f'<option value="{s.name}">{s.name}</option>' for s in severities),
        "</select></label>",
        '<label>Repositorio <select id="f-repo"><option value="">Todos</option>',
        *(_repository_option(t, report) for t in repositories),
        "</select></label>",
        '<label>Entorno <select id="f-env"><option value="">Producción y desarrollo</option>',
        '<option value="production">Producción</option>',
        '<option value="development">Desarrollo</option>',
        "</select></label>",
        f'<label class="check"><input type="checkbox" id="f-new"{new_disabled}> '
        "Solo nuevos</label>",
        "</div>",
    ]


def _repository_option(tally: RepositoryTally, report: Report) -> str:
    result = tally.result
    status = wording.STATUS_LABELS[result.status]
    notes = []
    if result.status is not ScanStatus.OK:
        notes.append(
            f"{result.repo} está en estado {status}: {wording.repository_note(tally)}. "
            "La falta de hallazgos no significa que esté limpio."
        )
    elif tally.other_branches:
        notes.append(f"{result.repo}: {wording.repository_note(tally)}.")
    if hidden := report.hidden_in(tally.findings):
        notes.append(f"Hallazgos de este repositorio ocultos por el umbral: {hidden}.")
    data = f' data-note="{escape_html(" ".join(notes))}"' if notes else ""
    suffix = "" if result.status is ScanStatus.OK else f" ({status})"
    return (
        f'<option value="{escape_html(result.repo.lower())}"{data}>'
        f"{escape_html(result.repo + suffix)}</option>"
    )


def _finding_row(tracked: TrackedFinding) -> str:
    finding = tracked.finding
    title = f'<span class="sub">{escape_html(finding.title)}</span>' if finding.title else ""
    cells = (
        f'<td class="keep">{_severity(finding.severity)}</td>',
        _cell(escape_html(finding.repo)),
        _cell(escape_html(finding.package)),
        _cell(escape_html(finding.installed_version)),
        _cell(escape_html(wording.fixed_version(finding))),
        _cell(html_link(finding.vulnerability_id, finding.url) + title),
        _cell(escape_html(finding.lockfile)),
        _cell(escape_html(wording.mark(tracked))),
    )
    return (
        f'<tr data-severity="{finding.severity.name}" '
        f'data-repo="{escape_html(finding.repo.lower())}" data-state="{tracked.state.value}">'
        f"{''.join(cells)}</tr>"
    )


def _resolved(report: Report) -> list[str]:
    listed = report.listed_resolved
    heading = f"<h2>Resueltos desde la ejecución anterior ({len(listed)})</h2>"
    if not listed:
        return [heading, _paragraph(wording.empty_resolved(report))]
    headers = (
        "Severidad", "Entorno", "Repositorio", "Paquete", "Última versión vista",
        "Vulnerabilidad", "Archivo",
    )
    return [
        heading,
        _paragraph(f"Ocultos por el umbral: {report.hidden_resolved}.", "soft"),
        *_table(headers, map(_resolved_row, listed)),
    ]


def _resolved_row(finding: Finding) -> str:
    return _row(
        (
            f'<td class="keep">{_severity(finding.severity)}</td>',
            _cell(wording.environment(finding.dev)),
            _cell(escape_html(finding.repo)),
            _cell(escape_html(finding.package)),
            _cell(escape_html(finding.installed_version)),
            _cell(html_link(finding.vulnerability_id, finding.url)),
            _cell(escape_html(finding.lockfile)),
        )
    )


def _removed(report: Report) -> list[str]:
    if not report.removed:
        return []
    rows = (
        _row((_cell(escape_html(r.repo)), _number(str(r.findings)))) for r in report.removed
    )
    return [
        "<h2>Repositorios que dejaron de analizarse</h2>",
        _paragraph(wording.REMOVED_NOTE, "warn"),
        *_table(("Repositorio", "Hallazgos que tenía"), rows),
    ]


def _repositories(report: Report) -> list[str]:
    heading = "<h2>Estado de todos los repositorios</h2>"
    if not report.repositories:
        return [heading, _paragraph(wording.attention(report))]
    rows = (
        _row(
            (
                _cell(escape_html(t.result.repo)),
                _cell(_status(t.result.status)),
                _cell(escape_html(t.result.branch or "-")),
                *_severity_cells(t),
                _number(wording.count_cell(t.development, t.result.status)),
                _number(wording.new_cell(t, report)),
                _number(str(t.not_updated)),
                _long(escape_html(wording.repository_note(t))),
            )
        )
        for t in report.repositories
    )
    headers = (
        "Repositorio", "Estado", "Rama", *_SEVERITY_HEADERS, "Desarrollo", "Nuevos",
        "Sin actualizar", "Nota",
    )
    return [heading, _paragraph(wording.ZERO_NOTE, "soft"), *_table(headers, rows)]


def _severity_cells(tally: RepositoryTally) -> tuple[str, ...]:
    production = tally.production
    return tuple(
        _number(wording.count_cell(production[s], tally.result.status)) for s in SEVERITIES
    )


def _severity(severity: Severity) -> str:
    style = f"dot sev-{severity.name.lower()}"
    return f'<span class="{style}" aria-hidden="true"></span>{severity.name}'


def _status(status: ScanStatus) -> str:
    return (
        f'<span class="status status-{status.value}">'
        f'<span class="icon" aria-hidden="true">{_STATUS_ICONS[status]}</span>'
        f"{wording.STATUS_LABELS[status]}</span>"
    )


def _paragraph(text: str, style: str = "") -> str:
    attribute = f' class="{style}"' if style else ""
    return f"<p{attribute}>{escape_html(text)}</p>"


def _cell(markup: str) -> str:
    return f"<td>{markup}</td>"


def _long(markup: str) -> str:
    return f'<td class="long">{markup}</td>'


def _number(text: str) -> str:
    return f'<td class="number">{text}</td>'


def _row(cells: Iterable[str]) -> str:
    return f"<tr>{''.join(cells)}</tr>"


def _head(headers: Sequence[str]) -> str:
    cells = "".join(f'<th scope="col">{header}</th>' for header in headers)
    return f"<thead><tr>{cells}</tr></thead>"


def _table(headers: Sequence[str], rows: Iterable[str]) -> list[str]:
    return ['<div class="scroll">', "<table>", _head(headers), "<tbody>", *rows, "</tbody>",
            "</table>", "</div>"]
