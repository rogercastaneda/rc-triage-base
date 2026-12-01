from collections import Counter
from collections.abc import Sequence

from rc_triage.core.text import clean, table
from rc_triage.core.wording import BASELINE, STATUS_LABELS
from rc_triage.models import (
    Comparison,
    FindingState,
    Notice,
    ScanResult,
    ScanStatus,
    Severity,
)

_SEVERITIES = tuple(reversed(Severity))


def comparison_text(comparison: Comparison) -> str:
    if comparison.previous_generated_at is None:
        return BASELINE
    states = Counter(t.state for t in comparison.findings)
    removed = (
        f"\nRepositorios que dejaron de analizarse: {len(comparison.removed)}"
        if comparison.removed
        else ""
    )
    return (
        "Respecto a la ejecución anterior: "
        f"nuevos: {states[FindingState.NEW]}, resueltos: {len(comparison.resolved)}, "
        f"sin actualizar: {states[FindingState.NOT_UPDATED]}{removed}"
    )


def summary_text(results: Sequence[ScanResult], notices: Sequence[Notice]) -> str:
    statuses = Counter(r.status for r in results)
    totals = ", ".join(
        f"{label}: {statuses[status]}"
        for status, label in STATUS_LABELS.items()
        if statuses[status]
    )
    rows = [
        ("REPOSITORIO", "ESTADO", "RAMA", *(s.name for s in _SEVERITIES), "DESARROLLO"),
        *map(_row, sorted(results, key=_most_affected_first)),
    ]
    sections = [
        _section(
            "Fallidos",
            (f"{r.repo}: {r.error}" for r in results if r.status is ScanStatus.FAILED),
        ),
        _section(
            "Archivos de dependencias sin analizar por completo",
            (
                f"{r.repo}: {', '.join(r.uncovered_manifests)}"
                for r in results
                if r.uncovered_manifests
            ),
        ),
        _section("Avisos", (f"{n.repo}: {n.reason}" for n in notices)),
    ]
    return "\n".join(
        [
            f"Repositorios: {len(results)} ({totals})",
            "Las columnas de severidad cuentan solo producción.",
            "",
            *table(rows),
            *(line for section in sections for line in section),
        ]
    )


def _row(result: ScanResult) -> tuple[str, ...]:
    label = STATUS_LABELS[result.status]
    if result.status in (ScanStatus.FAILED, ScanStatus.NO_COVERAGE):
        # A dash instead of zeros: nothing was analyzed.
        return (result.repo, label, result.branch or "-", *("-" for _ in _SEVERITIES), "-")
    production = Counter(f.severity for f in result.findings if not f.dev)
    development = sum(f.dev for f in result.findings)
    return (
        result.repo,
        label,
        result.branch,
        *(str(production[s]) for s in _SEVERITIES),
        str(development),
    )


def _most_affected_first(result: ScanResult) -> tuple[tuple[int, ...], int, str]:
    production = Counter(f.severity for f in result.findings if not f.dev)
    return (
        tuple(-production[s] for s in _SEVERITIES),
        -len(result.findings),
        result.repo.lower(),
    )


def _section(title: str, entries) -> list[str]:
    lines = [f"  {clean(entry)}" for entry in entries]
    return ["", f"{title}:", *lines] if lines else []
