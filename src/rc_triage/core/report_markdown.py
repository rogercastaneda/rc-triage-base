from collections.abc import Iterable, Sequence

from rc_triage.core import wording
from rc_triage.core.escaping import escape_markdown, markdown_link
from rc_triage.core.report import SEVERITIES, Report
from rc_triage.core.tally import RepositoryTally
from rc_triage.models import Finding, TrackedFinding

_SEVERITY_HEADERS = tuple(s.name for s in SEVERITIES)


def to_markdown(report: Report) -> str:
    sections = (
        _header(report),
        _attention(report),
        _notices(report),
        _totals(report),
        _most_affected(report),
        _findings(report, dev=False),
        _findings(report, dev=True),
        _resolved(report),
        _removed(report),
        _repositories(report),
    )
    return "\n\n".join("\n".join(section) for section in sections if section) + "\n"


def _header(report: Report) -> list[str]:
    return [
        f"# {wording.TITLE}",
        "",
        escape_markdown(wording.generated(report)),
        "",
        escape_markdown(wording.comparison(report)),
        "",
        escape_markdown(wording.threshold(report)),
    ]


def _attention(report: Report) -> list[str]:
    lines = [
        f"## {wording.attention_heading(report)}",
        "",
        f"> **{escape_markdown(wording.attention(report))}**",
    ]
    if not report.incomplete:
        return lines
    rows = (
        (
            escape_markdown(t.result.repo),
            f"**{wording.STATUS_LABELS[t.result.status]}**",
            escape_markdown(wording.repository_note(t)),
            str(t.not_updated),
        )
        for t in report.incomplete
    )
    headers = ("Repositorio", "Estado", "Motivo", "Hallazgos sin actualizar")
    return [*lines, "", *_table(headers, rows)]


def _notices(report: Report) -> list[str]:
    if not report.notices:
        return []
    rows = ((escape_markdown(n.repo), escape_markdown(n.reason)) for n in report.notices)
    return ["## Avisos", "", *_table(("Repositorio o patrón", "Aviso"), rows)]


def _totals(report: Report) -> list[str]:
    rows = []
    for dev, label in ((False, "Producción"), (True, "Desarrollo")):
        totals = report.totals(dev=dev)
        cells = (wording.total_cell(totals[s], report) for s in SEVERITIES)
        rows.append((label, *cells, wording.total_cell(totals.total(), report)))
    note = wording.totals_note(report)
    return [
        "## Totales por severidad",
        "",
        *_table(("Entorno", *_SEVERITY_HEADERS, "Total"), rows),
        *(["", escape_markdown(note)] if note else []),
    ]


def _most_affected(report: Report) -> list[str]:
    heading = "## Repositorios más afectados"
    if not report.most_affected:
        return [heading, "", "Ningún repositorio tiene hallazgos registrados. " + wording.ZERO_NOTE]
    rows = (
        (
            escape_markdown(t.result.repo),
            wording.STATUS_LABELS[t.result.status],
            *_severity_cells(t),
            wording.count_cell(t.development, t.result.status),
        )
        for t in report.most_affected
    )
    headers = ("Repositorio", "Estado", *_SEVERITY_HEADERS, "Desarrollo")
    note = f"{wording.MOST_AFFECTED_NOTE} {wording.ZERO_NOTE}"
    return [heading, "", note, "", *_table(headers, rows)]


def _findings(report: Report, *, dev: bool) -> list[str]:
    listed = report.listed(dev=dev)
    heading = f"## Hallazgos de {wording.environment(dev)} ({len(listed)})"
    if not listed:
        return [heading, "", escape_markdown(wording.empty_findings(report, dev=dev))]
    headers = (
        "Severidad", "Repositorio", "Paquete", "Instalada", "Corregida", "Vulnerabilidad",
        "Archivo", "Marca", "Título",
    )
    return [
        heading,
        "",
        f"Primero los que tienen corrección. Ocultos por el umbral: {report.hidden(dev=dev)}.",
        "",
        *_table(headers, map(_finding_row, listed)),
    ]


def _finding_row(tracked: TrackedFinding) -> tuple[str, ...]:
    finding = tracked.finding
    return (
        finding.severity.name,
        escape_markdown(finding.repo),
        escape_markdown(finding.package),
        escape_markdown(finding.installed_version),
        escape_markdown(wording.fixed_version(finding)),
        markdown_link(finding.vulnerability_id, finding.url),
        escape_markdown(finding.lockfile),
        wording.mark(tracked),
        escape_markdown(finding.title),
    )


def _resolved(report: Report) -> list[str]:
    listed = report.listed_resolved
    heading = f"## Resueltos desde la ejecución anterior ({len(listed)})"
    if not listed:
        return [heading, "", wording.empty_resolved(report)]
    headers = (
        "Severidad", "Entorno", "Repositorio", "Paquete", "Última versión vista",
        "Vulnerabilidad", "Archivo",
    )
    return [
        heading,
        "",
        f"Ocultos por el umbral: {report.hidden_resolved}.",
        "",
        *_table(headers, map(_resolved_row, listed)),
    ]


def _resolved_row(finding: Finding) -> tuple[str, ...]:
    return (
        finding.severity.name,
        wording.environment(finding.dev),
        escape_markdown(finding.repo),
        escape_markdown(finding.package),
        escape_markdown(finding.installed_version),
        markdown_link(finding.vulnerability_id, finding.url),
        escape_markdown(finding.lockfile),
    )


def _removed(report: Report) -> list[str]:
    if not report.removed:
        return []
    rows = ((escape_markdown(r.repo), str(r.findings)) for r in report.removed)
    return [
        "## Repositorios que dejaron de analizarse",
        "",
        wording.REMOVED_NOTE,
        "",
        *_table(("Repositorio", "Hallazgos que tenía"), rows),
    ]


def _repositories(report: Report) -> list[str]:
    heading = "## Estado de todos los repositorios"
    if not report.repositories:
        return [heading, "", escape_markdown(wording.attention(report))]
    rows = (
        (
            escape_markdown(t.result.repo),
            wording.STATUS_LABELS[t.result.status],
            escape_markdown(t.result.branch or "-"),
            *_severity_cells(t),
            wording.count_cell(t.development, t.result.status),
            wording.new_cell(t, report),
            str(t.not_updated),
            escape_markdown(wording.repository_note(t)),
        )
        for t in report.repositories
    )
    headers = (
        "Repositorio", "Estado", "Rama", *_SEVERITY_HEADERS, "Desarrollo", "Nuevos",
        "Sin actualizar", "Nota",
    )
    return [heading, "", wording.ZERO_NOTE, "", *_table(headers, rows)]


def _severity_cells(tally: RepositoryTally) -> tuple[str, ...]:
    production = tally.production
    return tuple(wording.count_cell(production[s], tally.result.status) for s in SEVERITIES)


def _table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    """Cells arrive already escaped."""
    lines = (headers, ("---",) * len(headers), *rows)
    return [f"| {' | '.join(cells)} |" for cells in lines]
