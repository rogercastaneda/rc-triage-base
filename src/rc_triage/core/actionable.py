"""What is worth notifying: production, severe enough and with a fix available."""

from collections.abc import Iterable

from rc_triage.core.compare import Identity, identity
from rc_triage.models import Finding, Severity, TrackedFinding

Groups = dict[Identity, tuple[TrackedFinding, ...]]


def is_actionable(finding: Finding, severity_min: Severity) -> bool:
    return not finding.dev and finding.has_fix and finding.severity >= severity_min


def by_identity(findings: Iterable[TrackedFinding]) -> Groups:
    """One finding may be listed several times, once per installed copy."""
    groups: dict[Identity, list[TrackedFinding]] = {}
    for tracked in findings:
        groups.setdefault(identity(tracked.finding), []).append(tracked)
    return {key: tuple(rows) for key, rows in groups.items()}


def actionable(findings: Iterable[TrackedFinding], severity_min: Severity) -> Groups:
    """Only the actionable rows: a development copy adds nothing to a production one."""
    return by_identity(t for t in findings if is_actionable(t.finding, severity_min))
