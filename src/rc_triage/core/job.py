"""What the workflow decides and shows after a run."""

from collections.abc import Mapping, Sequence
from typing import Any

from rc_triage.core.escaping import escape_markdown, single_line
from rc_triage.core.issue_plan import IssueReport
from rc_triage.core.wording import BASELINE, STATUS_LABELS
from rc_triage.models import ScanStatus

# 0: complete. 1: some repository failed, and its entry says so in the reports and the email.
_PUBLISHABLE = frozenset({0, 1})
_INCOMPLETE = (ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE)
_EXIT_NOT_RUN = 2


def can_publish(exit_code: int) -> bool:
    return exit_code in _PUBLISHABLE


def rejected_summary(exit_code: int) -> str:
    meaning = (
        "La configuración o la ejecución anterior no son válidas, o Trivy no pudo prepararse."
        if exit_code == _EXIT_NOT_RUN
        else "Error no previsto."
    )
    return (
        "## Escaneo\n\n"
        f"**No se publicó nada.** Código de salida: {exit_code}. {meaning} "
        "El motivo está en el registro del paso."
    )


def scan_summary(exit_code: int, document: Mapping[str, Any]) -> str:
    """Markdown for the job summary, from a complete dataset."""
    totals, comparison = document["summary"], document["comparison"]
    statuses = ", ".join(
        f"{label}: {totals['statuses'][status.value]}"
        for status, label in STATUS_LABELS.items()
    )
    outcome = (
        "Todos los repositorios se pudieron procesar."
        if exit_code == 0
        else "Algún repositorio falló: los reportes se publican y la ejecución continúa."
    )
    changes = (
        BASELINE
        if comparison["baseline"]
        else f"Respecto a la ejecución anterior: nuevos: {comparison['new']}, "
        f"resueltos: {comparison['resolved']}, sin actualizar: {comparison['not_updated']}."
    )
    sections = [
        "## Escaneo",
        f"Código de salida: {exit_code}. {outcome}",
        f"Repositorios: {totals['repositories']} ({statuses}). Hallazgos: {totals['findings']} "
        f"(de producción: {totals['production_findings']}).",
        changes,
    ]
    if incomplete := _with_status(document, _INCOMPLETE):
        sections.append(
            "### Advertencia: repositorios sin análisis completo\n\n"
            "No significa que estén limpios.\n\n"
            + _table(
                ("Repositorio", "Estado", "Sin analizar por completo"),
                [
                    (
                        r["repo"],
                        STATUS_LABELS[ScanStatus(r["status"])],
                        ", ".join(r["uncovered_manifests"]) or "-",
                    )
                    for r in incomplete
                ],
            )
        )
    if failed := _with_status(document, (ScanStatus.FAILED,)):
        sections.append(
            "### Repositorios fallidos\n\n"
            + _table(("Repositorio", "Motivo"), [(r["repo"], r["error"]) for r in failed])
        )
    return "\n\n".join(sections)


def failed_warning(document: Mapping[str, Any]) -> str:
    """One annotation for all of them. It does not fail the run. Empty if there are none."""
    names = [r["repo"] for r in _with_status(document, (ScanStatus.FAILED,))]
    if not names:
        return ""
    return annotation(
        "warning",
        "Repositorios fallidos",
        f"No se pudieron analizar: {', '.join(names)}. El motivo está en el resumen de la "
        "ejecución.",
    )


def incomplete_warning(document: Mapping[str, Any]) -> str:
    """One annotation for all of them, since GitHub shows few per step. Empty if there are none."""
    names = [
        f"{r['repo']} ({STATUS_LABELS[ScanStatus(r['status'])]})"
        for r in _with_status(document, _INCOMPLETE)
    ]
    if not names:
        return ""
    return annotation(
        "warning",
        "Análisis incompleto",
        f"Repositorios sin análisis completo, que no se pueden dar por limpios: {', '.join(names)}",
    )


def annotation(level: str, title: str, message: str) -> str:
    """A workflow command. The message may quote third parties, so it stays on one line and
    cannot start another command. Titles are constants.
    """
    data = single_line(message).replace("%", "%25")
    return f"::{level} title={title}::{data}"


def issues_summary(report: IssueReport) -> str:
    """Markdown for the job summary."""
    sections = [
        "## Issues",
        f"Con cambios: {len(report.done)}. Sin cambios, y por eso sin escritura: "
        f"{report.unchanged}.",
    ]
    if report.done:
        sections.append(
            _table(
                ("Repositorio", "Issue", "Acción"),
                # The repository goes with the number, which alone would read as one of the
                # central repository.
                [(repo, f"{repo}#{number}", action.value) for repo, action, number in report.done],
            )
        )
    if report.pending:
        sections.append(
            f"Pendientes para la siguiente ejecución: {escape_markdown(', '.join(report.pending))}."
        )
    for title, entries in (("Errores", report.errors), ("Advertencias", report.warnings)):
        if entries:
            lines = "\n".join(f"- {escape_markdown(entry)}" for entry in entries)
            sections.append(f"### {title}\n\n{lines}")
    return "\n\n".join(sections)


def _with_status(
    document: Mapping[str, Any], statuses: Sequence[ScanStatus]
) -> list[Mapping[str, Any]]:
    return [r for r in document["repositories"] if r["status"] in statuses]


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    cells = [[escape_markdown(cell) for cell in row] for row in rows]
    lines = [headers, ("---",) * len(headers), *cells]
    return "\n".join(f"| {' | '.join(line)} |" for line in lines)
