"""The text of an issue: grouped by package, within the size limit and inert."""

import re

import pytest
from builders import BEFORE, repository, seen

from rc_triage.core.actionable import actionable
from rc_triage.core.escaping import code_span
from rc_triage.core.issue_body import (
    MAX_BODY_BYTES,
    findings_body,
    issue_title,
    marked_repository,
)
from rc_triage.core.links import CentralLinks
from rc_triage.models import FindingState, ScanStatus, Severity

LINKS = CentralLinks("me/central")
# What GitHub reads in the plain text of a body.
_ACTIVE = ("@", "#1", "evil/repo", "github.com/evil", "www.", "<", "](", "deadbeef")
_HOSTILE = (
    "@scope/name",
    "#123",
    "evil/repo#1",
    "GH-1",
    "https://github.com/evil/repo/issues/1",
    "www.example.invalid",
    "<img src=x onerror=1>",
    "[x](https://example.invalid)",
    "deadbeef" * 5,
    "a`b",
    "``a`` @org/team ```",
    "`",
    "x\n- [ ] @someone\n# title",
    "a | b",
    "<!-- rc-triage:repo=acme/api -->",
    "$x$ :smile: **bold** _it_ ~~no~~",
    "right‮left",
    "ends with backslash \\",
)


def body(*findings, status=ScanStatus.OK, repo="acme/web", **options):
    groups = actionable(findings, Severity.HIGH)
    return findings_body(
        repository(repo, status), groups, severity_min=Severity.HIGH, links=LINKS, **options
    )


def outside_code(markdown):
    """What is left once code spans are removed, reading them as CommonMark does: a run of
    backticks closes with the next run of the same length, within the same line.
    """
    lines = []
    for line in markdown.split("\n"):
        runs = list(re.finditer("`+", line))
        kept, position, index = [], 0, 0
        while index < len(runs):
            opening = runs[index]
            closing = next(
                (i for i in range(index + 1, len(runs))
                 if len(runs[i].group()) == len(opening.group())),
                None,
            )
            if closing is None:
                index += 1
                continue
            kept.append(line[position : opening.start()])
            position, index = runs[closing].end(), closing + 1
        kept.append(line[position:])
        lines.append("".join(kept))
    return "\n".join(lines)


@pytest.mark.parametrize("value", _HOSTILE)
def test_third_party_text_stays_inside_code_spans(value):
    clean = body(seen(package="p", lockfile="l", vulnerability_id="v", installed_version="i",
                      fixed_version="f"))
    hostile = body(seen(package=value, lockfile=value, vulnerability_id=value,
                        installed_version=value, fixed_version=value, branch=value, title=value,
                        url=value))

    # Outside code spans nothing differs from a harmless issue, apart from nothing at all.
    assert outside_code(hostile) == outside_code(clean)


@pytest.mark.parametrize("value", _HOSTILE)
def test_branch_and_paths_stay_inside_code_spans(value):
    groups = actionable([seen(package=value)], Severity.HIGH)
    text = findings_body(
        repository(branch=value), groups, severity_min=Severity.HIGH, links=LINKS
    )

    visible = outside_code(text).replace("<!-- rc-triage:repo=acme/web -->", "")
    visible = visible.replace("https://github.com/me/central", "").replace(
        "[Reporte completo](", ""
    ).replace("[Archivos publicados](", "")
    assert not [active for active in _ACTIVE if active in visible]


@pytest.mark.parametrize(
    "value, expected",
    [
        ("@a/b", "`@a/b`"),
        ("a`b", "``a`b``"),
        ("`a", "`` `a ``"),
        ("a``", "``` a`` ```"),
        ("  ", "`-`"),
        ("", "`-`"),
        ("a\r\nb", "`a  b`"),
    ],
)
def test_code_span_cannot_be_closed_by_its_value(value, expected):
    assert code_span(value) == expected


def test_very_long_value_is_cut():
    assert len(code_span("x" * 10_000)) < 400


def test_body_is_grouped_by_package_with_every_required_datum():
    text = body(
        seen(package="lodash", installed_version="4.0.0", fixed_version="4.17.21",
             vulnerability_id="CVE-1"),
        seen(package="lodash", installed_version="3.0.0", fixed_version="4.17.21",
             vulnerability_id="CVE-1"),
        seen(package="lodash", installed_version="4.0.0", fixed_version="4.17.19, 3.1.0",
             vulnerability_id="CVE-2", severity=Severity.CRITICAL),
        seen(package="lodash", lockfile="api/yarn.lock", vulnerability_id="CVE-1",
             fixed_version=""),
        seen(package="other", vulnerability_id="CVE-3"),
        seen(package="hidden", dev=True),
    )

    assert text.count("### `lodash`") == 1 and "hidden" not in text
    assert "Archivo `package-lock.json`, instaladas: `3.0.0`, `4.0.0`" in text
    assert "- `CVE-2` · CRITICAL · se corrige en `4.17.19, 3.1.0`" in text
    assert text.count("- `CVE-1` · HIGH · se corrige en `4.17.21`") == 1
    assert "- `CVE-1` · HIGH · corregida, versión sin indicar" in text
    assert "Archivo `api/yarn.lock`" in text
    assert "**4 hallazgos** (1 CRITICAL, 3 HIGH) en 2 paquetes." in text
    assert LINKS.report in text and LINKS.published in text
    assert text.index("CVE-2") < text.index("- `CVE-1`", text.index("`package-lock.json`"))


def test_most_severe_package_comes_first():
    text = body(seen(package="aaa"), seen(package="zzz", severity=Severity.CRITICAL))

    assert text.index("### `zzz`") < text.index("### `aaa`")


def test_not_updated_finding_is_marked_with_the_date_it_was_seen():
    text = body(seen(FindingState.NOT_UPDATED), status=ScanStatus.FAILED)

    assert f"sin actualizar (visto el {BEFORE.date().isoformat()})" in text
    assert "el último análisis falló" in text


def test_body_does_not_depend_on_when_the_run_happened():
    assert BEFORE.date().isoformat() not in body(seen(scanned_at=BEFORE))


def many(packages, per_package=5):
    return [
        seen(package=f"paquete-ñandú-{p:04}", vulnerability_id=f"CVE-{p}-{v}")
        for p in range(packages)
        for v in range(per_package)
    ]


def test_oversized_body_is_cut_at_whole_packages_and_says_so():
    text = body(*many(800))

    assert len(text.encode()) <= MAX_BODY_BYTES <= 65_536
    shown = text.count("\n### ")
    assert 0 < shown < 800
    assert text.count("\n- ") == shown * 5
    assert (
        f"**Lista recortada** por el límite de tamaño de GitHub. Quedan fuera: {800 - shown} "
        f"paquetes con {(800 - shown) * 5} hallazgos." in text
    )
    assert "**4000 hallazgos**" in text
    assert text.endswith("en el texto.")


def test_package_too_large_to_fit_still_leaves_a_note():
    text = body(*many(1, per_package=3000))

    assert len(text.encode()) <= MAX_BODY_BYTES
    assert "Quedan fuera: 1 paquete con 3000 hallazgos." in text
    assert marked_repository(text, labelled=False) == "acme/web"


def test_body_within_the_limit_is_not_cut():
    assert "Lista recortada" not in body(*many(20))


def test_title_contains_the_project_name():
    assert issue_title("acme/web") == "Dependencias vulnerables en web (acme)"


def test_marker_is_read_back_from_the_body():
    assert marked_repository(body(seen(), repo="Acme/Web"), labelled=False) == "acme/web"
