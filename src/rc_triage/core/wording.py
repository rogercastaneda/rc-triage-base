"""Texts shared by every report. They are plain text: each renderer escapes them."""

from datetime import UTC, datetime

from rc_triage.core.report import Report
from rc_triage.core.tally import RepositoryTally
from rc_triage.models import Finding, FindingState, ScanStatus, TrackedFinding

STATUS_LABELS = {
    ScanStatus.OK: "ok",
    ScanStatus.PARTIAL: "parcial",
    ScanStatus.NO_COVERAGE: "sin cobertura",
    ScanStatus.FAILED: "falló",
}
TITLE = "Reporte de dependencias vulnerables"
BASELINE = (
    "Línea base: no hay una ejecución anterior con la que comparar, "
    "así que ningún hallazgo se marca como nuevo."
)
MOST_AFFECTED_NOTE = (
    "Las columnas de severidad cuentan producción y ordenan la lista, de CRITICAL a UNKNOWN."
)
REMOVED_NOTE = (
    "Estaban en la ejecución anterior y no en esta: quitados de la configuración, omitidos por un "
    "filtro o ausentes del listado. Sus hallazgos no cuentan como resueltos."
)
ZERO_NOTE = (
    "Un guion indica que no hay dato: en un repositorio que no está en estado ok, "
    "la falta de hallazgos no significa que esté limpio."
)


def counted(amount: int, singular: str, plural: str) -> str:
    return f"{amount} {singular if amount == 1 else plural}"


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def generated(report: Report) -> str:
    database = report.scanner.db_updated_at[:10] or "fecha desconocida"
    return (
        f"Generado el {timestamp(report.generated_at)} con Trivy {report.scanner.version} "
        f"(base de datos: {database})."
    )


def comparison(report: Report) -> str:
    if report.previous_generated_at is None:
        return BASELINE
    new = counted(report.count(FindingState.NEW), "nuevo", "nuevos")
    resolved = counted(len(report.resolved), "resuelto", "resueltos")
    return (
        f"Comparado con la ejecución del {timestamp(report.previous_generated_at)}: "
        f"{new} (ocultos por el umbral: {report.hidden_new}), "
        f"{resolved} (ocultos por el umbral: {report.hidden_resolved}) y "
        f"{report.count(FindingState.NOT_UPDATED)} sin actualizar."
    )


def threshold(report: Report) -> str:
    production, development = report.hidden(dev=False), report.hidden(dev=True)
    return (
        f"Umbral de severidad: {report.severity_min.name}. Hallazgos ocultos en las listas: "
        f"{production + development} ({production} de producción y {development} de desarrollo). "
        "Los totales sí los cuentan, findings.json y findings.csv están completos y UNKNOWN "
        "nunca se oculta."
    )


def all_complete(report: Report) -> bool:
    return bool(report.repositories) and not report.incomplete


def attention_heading(report: Report) -> str:
    if all_complete(report):
        return "Cobertura del análisis"
    return "Atención: repositorios sin análisis completo"


def attention(report: Report) -> str:
    if not report.repositories:
        text = "No se analizó ningún repositorio: este reporte no dice nada sobre tus dependencias."
    elif report.incomplete:
        amount = counted(len(report.incomplete), "repositorio", "repositorios")
        text = f"{amount} sin análisis completo. No significa que estén limpios."
    else:
        text = "Todos los repositorios están en estado ok."
    # A pattern that matched nothing leaves only a notice behind.
    return f"{text} Revisa los avisos." if report.notices else text


def totals_note(report: Report) -> str:
    notes = []
    if report.incomplete or not report.repositories:
        notes.append("Los totales no incluyen lo que no se pudo analizar.")
    if carried := report.count(FindingState.NOT_UPDATED):
        notes.append(
            f"Hallazgos sin actualizar incluidos, vistos en una ejecución anterior: {carried}."
        )
    return " ".join(notes)


def empty_findings(report: Report, *, dev: bool) -> str:
    environment_name = environment(dev)
    notes = [f"No hay hallazgos de {environment_name} en la lista."]
    if hidden := report.hidden(dev=dev):
        notes.append(f"Ocultos por el umbral: {hidden}.")
    if report.incomplete or not report.repositories:
        notes.append("Faltan repositorios por analizar: no significa que estén limpios.")
    return " ".join(notes)


def empty_resolved(report: Report) -> str:
    if report.baseline:
        return "Sin ejecución anterior, no hay hallazgos resueltos."
    if report.hidden_resolved:
        return f"Los resueltos quedan bajo el umbral. Ocultos: {report.hidden_resolved}."
    return "No hay hallazgos resueltos."


def environment(dev: bool) -> str:
    return "desarrollo" if dev else "producción"


def fixed_version(finding: Finding) -> str:
    if finding.fixed_version:
        return finding.fixed_version
    return "corregida, versión sin indicar" if finding.has_fix else "sin corrección"


def mark(tracked: TrackedFinding) -> str:
    if tracked.state is FindingState.NEW:
        return "nuevo"
    if tracked.state is FindingState.NOT_UPDATED:
        seen = tracked.finding.scanned_at.astimezone(UTC).date().isoformat()
        return f"sin actualizar (visto el {seen})"
    return ""


def repository_note(tally: RepositoryTally) -> str:
    result = tally.result
    uncovered = ", ".join(result.uncovered_manifests)
    notes = []
    if result.status is ScanStatus.FAILED:
        notes.append(result.error or "falló sin un motivo registrado")
    elif result.status is ScanStatus.NO_COVERAGE:
        notes.append("no se analizó ningún archivo de dependencias")
        if uncovered:
            notes.append(f"pendientes: {uncovered}")
    elif uncovered:
        notes.append(f"sin analizar por completo: {uncovered}")
    if tally.other_branches:
        notes.append(
            f"se escaneó la rama {result.branch}; quedan hallazgos sin actualizar de: "
            f"{', '.join(tally.other_branches)}"
        )
    return "; ".join(notes)


def count_cell(amount: int, status: ScanStatus) -> str:
    """A zero is printed only for a complete scan: elsewhere it would read as clean."""
    return str(amount) if amount or status is ScanStatus.OK else "-"


def total_cell(amount: int, report: Report) -> str:
    return str(amount) if amount or report.analyzed_something else "-"


def new_cell(tally: RepositoryTally, report: Report) -> str:
    return "-" if report.baseline else count_cell(tally.new, tally.result.status)
