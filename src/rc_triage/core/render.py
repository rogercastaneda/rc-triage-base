from collections import Counter
from collections.abc import Sequence

from rc_triage.core.text import clean, table
from rc_triage.models import Finding, ScanResult, ScanStatus, Severity

_HEADERS = ("SEVERIDAD", "PAQUETE", "INSTALADA", "CORREGIDA", "ID", "ENTORNO", "ARCHIVO")


def to_text(result: ScanResult) -> str:
    if result.status is ScanStatus.FAILED:
        return f"Repositorio: {result.repo}\nFalló el escaneo: {clean(result.error)}"
    lines = [
        f"Repositorio: {result.repo} (rama {clean(result.branch)}, commit {result.commit[:7]})",
        *_scanner_lines(result),
        "",
    ]
    uncovered = [f"Sin analizar por completo: {clean(p)}" for p in result.uncovered_manifests]
    if result.status is ScanStatus.NO_COVERAGE:
        return "\n".join(
            [
                *lines,
                "Sin cobertura: no hay ningún lockfile analizable.",
                "Esto no significa que el repositorio esté libre de vulnerabilidades.",
                *uncovered,
            ]
        )
    targets = [
        f"  {clean(t.lockfile)} ({t.ecosystem}): "
        f"{t.packages} paquetes, {t.dev_packages} de desarrollo"
        for t in result.targets
    ]
    warning = (
        ["Análisis parcial: este resultado no significa que el repositorio esté libre de "
         "vulnerabilidades."]
        if result.status is ScanStatus.PARTIAL
        else []
    )
    return "\n".join(
        [
            *lines,
            "Archivos analizados:",
            *targets,
            *uncovered,
            *warning,
            "",
            *_finding_lines(result.findings),
        ]
    )


def _scanner_lines(result: ScanResult) -> list[str]:
    if result.scanner is None:
        return []
    database = result.scanner.db_updated_at[:10] or "desconocida"
    return [f"Trivy {result.scanner.version}, base de datos del {database}"]


def _finding_lines(findings: Sequence[Finding]) -> list[str]:
    if not findings:
        return ["Vulnerabilidades: 0"]
    counts = Counter(f.severity for f in findings)
    by_severity = ", ".join(f"{s.name} {counts[s]}" for s in reversed(Severity) if counts[s])
    fixable = sum(f.has_fix for f in findings)
    rows = [
        _HEADERS,
        *(
            (
                f.severity.name,
                f.package,
                f.installed_version,
                f.fixed_version or "sin corrección",
                f.vulnerability_id,
                "desarrollo" if f.dev else "producción",
                f.lockfile,
            )
            for f in findings
        ),
    ]
    heading = f"Vulnerabilidades: {len(findings)} ({by_severity}), {fixable} con corrección"
    return [heading, "", *table(rows)]
