"""Title and body of the issue of one repository.

The body must depend only on the findings and the repository status: an issue is rewritten
whenever it differs. Every value that comes from a scanned repository goes in a code span.
"""

import re
from collections import Counter
from collections.abc import Sequence
from datetime import UTC

from rc_triage.core.actionable import Groups
from rc_triage.core.escaping import code_span
from rc_triage.core.links import CentralLinks
from rc_triage.core.snapshot import RepositoryState
from rc_triage.core.wording import counted
from rc_triage.models import FindingState, ScanStatus, Severity, TrackedFinding

# GitHub rejects bodies over 65536. Measured in bytes, which is never less than in characters.
MAX_BODY_BYTES = 65_000
_MARKER = re.compile(
    r"^<!-- rc-triage:repo=(?P<repo>[a-z0-9._-]+/[a-z0-9._-]+) -->\r?$", re.MULTILINE
)
_FOOTER = (
    "---\n\nrc-triage mantiene esta issue: sobrescribe los cambios que hagas en el título "
    "y en el texto."
)
_INCOMPLETE = {
    ScanStatus.PARTIAL: "quedó parcial",
    ScanStatus.NO_COVERAGE: "no analizó ningún archivo de dependencias",
    ScanStatus.FAILED: "falló",
}

# Package, then lockfile, then vulnerability, then the installed copies.
_Lockfiles = dict[str, dict[str, tuple[TrackedFinding, ...]]]


def issue_title(repo: str) -> str:
    owner, _, name = repo.partition("/")
    return f"Dependencias vulnerables en {name} ({owner})"


def marked_repository(body: str, *, labelled: bool) -> str | None:
    """The marker must be a whole line. Without the label only the first line counts, so that
    an issue that merely mentions the marker is never taken over.

    Third-party text cannot forge it: it is always on one line, inside a code span.
    """
    match = _MARKER.search(body) if labelled else _MARKER.match(body)
    return match["repo"] if match else None


def findings_body(
    repository: RepositoryState,
    groups: Groups,
    *,
    severity_min: Severity,
    links: CentralLinks,
    limit: int = MAX_BODY_BYTES,
) -> str:
    packages = _by_package(groups)
    severities = Counter(max(t.finding.severity for t in rows) for rows in groups.values())
    amounts = ", ".join(f"{severities[s]} {s.name}" for s in sorted(severities, reverse=True))
    status = _status_line(repository)
    if any(t.state is FindingState.NOT_UPDATED for rows in groups.values() for t in rows):
        status += (
            " Lo marcado como «sin actualizar» viene de un análisis anterior: "
            "no se ha podido comprobar si sigue ahí."
        )
    head = (
        _marker(repository.repo),
        f"Dependencias de producción de {code_span(repository.repo)} con severidad "
        f"{severity_min.name} o superior y con corrección disponible.",
        status,
        f"**{counted(len(groups), 'hallazgo', 'hallazgos')}** ({amounts}) en "
        f"{counted(len(packages), 'paquete', 'paquetes')}.",
        _report_links(links),
    )
    blocks = tuple(_package_block(name, lockfiles) for name, lockfiles in packages)
    full = _join(*head, *blocks, _FOOTER)
    if _size(full) <= limit:
        return full
    kept = _join(*head, _truncation(packages, links), _FOOTER)
    for count in range(1, len(blocks)):
        candidate = _join(
            *head, *blocks[:count], _truncation(packages[count:], links), _FOOTER
        )
        if _size(candidate) > limit:
            break
        kept = candidate
    return kept


def closed_body(repo: str, links: CentralLinks) -> str:
    return _join(
        _marker(repo),
        f"No quedan hallazgos accionables en {code_span(repo)} según un análisis completo.",
        _report_links(links),
        _FOOTER,
    )


def incomplete_body(repository: RepositoryState, links: CentralLinks) -> str:
    """Nothing actionable is listed, but the scan cannot tell that nothing is left."""
    return _join(
        _marker(repository.repo),
        f"El último análisis de {code_span(repository.repo)} "
        f"{_INCOMPLETE[repository.status]} y no lista hallazgos accionables. La issue sigue "
        "abierta hasta que un análisis completo lo confirme.",
        _report_links(links),
        _FOOTER,
    )


def _marker(repo: str) -> str:
    return f"<!-- rc-triage:repo={repo.lower()} -->"


def _status_line(repository: RepositoryState) -> str:
    if repository.status is ScanStatus.OK:
        return f"Último análisis: completo, rama {code_span(repository.branch)}."
    return (
        f"**Atención:** el último análisis {_INCOMPLETE[repository.status]}, así que la lista "
        "puede estar incompleta."
    )


def _report_links(links: CentralLinks) -> str:
    return f"[Reporte completo]({links.report}) · [Archivos publicados]({links.published})"


def _by_package(groups: Groups) -> tuple[tuple[str, _Lockfiles], ...]:
    """Most severe first, so that a truncated body keeps what matters most."""
    packages: dict[str, _Lockfiles] = {}
    for (_, lockfile, package, vulnerability), rows in groups.items():
        packages.setdefault(package, {}).setdefault(lockfile, {})[vulnerability] = rows

    def order(item: tuple[str, _Lockfiles]) -> tuple[int, str, str]:
        name, lockfiles = item
        worst = max(
            t.finding.severity
            for vulnerabilities in lockfiles.values()
            for rows in vulnerabilities.values()
            for t in rows
        )
        return (-worst, name.lower(), name)

    return tuple(sorted(packages.items(), key=order))


def _package_block(name: str, lockfiles: _Lockfiles) -> str:
    sections = [f"### {code_span(name)}"]
    for lockfile, vulnerabilities in sorted(lockfiles.items()):
        installed = {t.finding.installed_version for rows in vulnerabilities.values() for t in rows}
        label = "instalada" if len(installed) == 1 else "instaladas"
        sections.append(f"Archivo {code_span(lockfile)}, {label}: {_spans(installed)}")
        ordered = sorted(
            vulnerabilities.items(),
            key=lambda item: (-max(t.finding.severity for t in item[1]), item[0]),
        )
        sections.append("\n".join(_vulnerability_line(key, rows) for key, rows in ordered))
    return _join(*sections)


def _vulnerability_line(vulnerability: str, rows: Sequence[TrackedFinding]) -> str:
    severity = max(t.finding.severity for t in rows)
    fixed = {t.finding.fixed_version for t in rows} - {""}
    correction = (
        f"se corrige en {_spans(fixed)}" if fixed else "corregida, versión sin indicar"
    )
    line = f"- {code_span(vulnerability)} · {severity.name} · {correction}"
    if all(t.state is FindingState.NOT_UPDATED for t in rows):
        seen = max(t.finding.scanned_at for t in rows).astimezone(UTC).date().isoformat()
        line += f" · sin actualizar (visto el {seen})"
    return line


def _truncation(omitted: Sequence[tuple[str, _Lockfiles]], links: CentralLinks) -> str:
    findings = sum(len(v) for _, lockfiles in omitted for v in lockfiles.values())
    return (
        "**Lista recortada** por el límite de tamaño de GitHub. Quedan fuera: "
        f"{counted(len(omitted), 'paquete', 'paquetes')} con "
        f"{counted(findings, 'hallazgo', 'hallazgos')}. Consulta el "
        f"[reporte completo]({links.report})."
    )


def _spans(values: set[str]) -> str:
    return ", ".join(map(code_span, sorted(values)))


def _join(*sections: str) -> str:
    return "\n\n".join(sections)


def _size(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))
