import pytest
from builders import NOW, finding, old, previous, result

from rc_triage.core.compare import compare
from rc_triage.core.export import REPOSITORY_COLUMNS, to_repository_rows
from rc_triage.core.report import build_report
from rc_triage.core.report_html import to_html
from rc_triage.core.report_markdown import to_markdown
from rc_triage.core.tally import tally_repositories
from rc_triage.models import Notice, ScannerInfo, ScanStatus, Severity


def make(results, before=None, *, severity_min=Severity.MEDIUM, notices=()):
    return build_report(
        compare(results, before),
        notices,
        scanner=ScannerInfo("0.76.2", "2026-01-15T00:00:00Z"),
        generated_at=NOW,
        severity_min=severity_min,
    )


def every_severity(**overrides):
    return [
        finding(vulnerability_id=f"CVE-{s.name}", severity=s, **overrides) for s in Severity
    ]


def section(markdown, heading):
    return markdown.split(f"## {heading}")[1].split("\n## ")[0]


def sample():
    web = [
        finding(vulnerability_id="CVE-PROD"),
        finding(vulnerability_id="CVE-DEV", dev=True),
    ]
    stored = previous(
        old(vulnerability_id="CVE-PROD"),
        old(vulnerability_id="CVE-SOLVED"),
        old("acme/api", vulnerability_id="CVE-STALE"),
        old("acme/gone", vulnerability_id="CVE-GONE"),
    )
    results = [
        result(findings=web),
        result("acme/api", status=ScanStatus.FAILED, error="git clone: código 128"),
        result(
            "acme/shop", status=ScanStatus.PARTIAL, uncovered_manifests=("web/package.json",)
        ),
        result("acme/docs", status=ScanStatus.NO_COVERAGE),
        result("acme/clean"),
    ]
    return make(results, stored, notices=[Notice("acme/old-*", "sin coincidencias")])


@pytest.mark.parametrize(
    ("severity_min", "listed"),
    [
        (Severity.LOW, ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]),
        (Severity.MEDIUM, ["CRITICAL", "HIGH", "MEDIUM", "UNKNOWN"]),
        (Severity.HIGH, ["CRITICAL", "HIGH", "UNKNOWN"]),
        (Severity.CRITICAL, ["CRITICAL", "UNKNOWN"]),
    ],
)
def test_threshold_limits_the_lists_and_never_hides_unknown(severity_min, listed):
    report = make([result(findings=every_severity())], severity_min=severity_min)

    assert [t.finding.severity.name for t in report.listed(dev=False)] == listed
    assert report.hidden(dev=False) == len(Severity) - len(listed)
    assert report.totals(dev=False).total() == len(Severity)


def test_both_reports_state_how_many_findings_the_threshold_hides():
    results = [result(findings=[*every_severity(), *every_severity(dev=True, package="dev-only")])]
    report = make(results, severity_min=Severity.HIGH)

    for text in (to_markdown(report), to_html(report)):
        assert "Umbral de severidad: HIGH" in text
        assert "4 (2 de producción y 2 de desarrollo)" in text
        assert "CVE-MEDIUM" not in text
        assert "CVE-LOW" not in text
        assert "CVE-UNKNOWN" in text


def test_threshold_applies_to_resolved_and_counts_the_new_ones_it_hides():
    before = previous(old(vulnerability_id="CVE-SOLVED", severity=Severity.LOW))
    report = make([result(findings=[finding(severity=Severity.LOW)])], before)

    assert (report.hidden_resolved, report.hidden_new) == (1, 1)
    assert report.listed_resolved == ()
    assert "CVE-SOLVED" not in to_markdown(report) + to_html(report)


def test_production_and_development_are_listed_apart():
    report = sample()
    markdown = to_markdown(report)
    page = to_html(report)

    production = section(markdown, "Hallazgos de producción")
    development = section(markdown, "Hallazgos de desarrollo")
    assert "CVE-PROD" in production and "CVE-DEV" not in production
    assert "CVE-DEV" in development and "CVE-PROD" not in development
    body = page.split('<tbody data-env="production">')[1].split("</tbody>")[0]
    assert "CVE-PROD" in body and "CVE-DEV" not in body


def test_findings_with_a_fix_come_first():
    findings = [
        finding(vulnerability_id="CVE-NOFIX", severity=Severity.CRITICAL, has_fix=False,
                fixed_version=""),
        finding(vulnerability_id="CVE-FIX", severity=Severity.MEDIUM),
    ]
    markdown = to_markdown(make([result(findings=findings)]))

    assert markdown.index("CVE-FIX") < markdown.index("CVE-NOFIX")
    assert "sin corrección" in markdown


def test_each_finding_row_answers_every_question():
    shown = finding(package="lodash", installed_version="4.0.0", fixed_version="4.17.21",
                    lockfile="app/yarn.lock", vulnerability_id="CVE-ROW")
    report = make([result(findings=[shown])])
    row = next(line for line in to_markdown(report).splitlines() if "CVE-ROW" in line)
    markup = next(line for line in to_html(report).splitlines() if "CVE-ROW" in line)

    for value in ("acme/web", "lodash", "4.0.0", "4.17.21", "HIGH", "CVE-ROW", "app/yarn.lock"):
        assert value in row
        assert value in markup


def test_markdown_shows_incomplete_repositories_first_and_never_as_clean():
    markdown = to_markdown(sample())
    attention = section(markdown, "Atención")

    assert markdown.index("## Atención") < markdown.index("## Totales")
    assert "3 repositorios sin análisis completo" in attention
    assert "| acme/api | **falló** | git clone: código 128 | 1 |" in attention
    assert "| acme/docs | **sin cobertura** |" in attention
    assert "| acme/shop | **parcial** | sin analizar por completo: web/package.json |" in attention
    assert "acme/clean" not in attention
    rows = section(markdown, "Estado de todos los repositorios")
    assert "| acme/docs | sin cobertura | main | - | - | - | - | - | - | - | 0 |" in rows
    assert "| acme/clean | ok | main | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |" in rows
    assert "| acme/api | falló | - | - | 1 | - | - | - | - | - | 1 |" in rows
    assert "Los totales no incluyen lo que no se pudo analizar." in markdown


@pytest.mark.parametrize("render", [to_markdown, to_html])
def test_complete_run_with_notices_asks_to_review_them(render):
    text = render(make([result()], notices=[Notice("acme/old-*", "sin coincidencias")]))

    assert "Cobertura del análisis" in text
    assert "Todos los repositorios están en estado ok. Revisa los avisos." in text
    assert "Atención" not in text


@pytest.mark.parametrize("render", [to_markdown, to_html])
def test_every_repository_appears_with_its_status(render):
    text = render(sample())

    for name in ("acme/web", "acme/api", "acme/shop", "acme/docs", "acme/clean"):
        assert name in text
    for label in ("falló", "parcial", "sin cobertura", "ok"):
        assert label in text


@pytest.mark.parametrize("render", [to_markdown, to_html])
def test_reports_show_new_resolved_stale_and_removed(render):
    text = render(sample())

    assert "Comparado con la ejecución del 2026-01-08 12:00 UTC" in text
    assert "sin actualizar (visto el 2026-01-08)" in text
    assert "CVE-SOLVED" in text
    assert "dejaron de analizarse" in text
    assert "acme/gone" in text
    assert "CVE-GONE" not in text
    assert "sin coincidencias" in text


@pytest.mark.parametrize("render", [to_markdown, to_html])
def test_first_report_says_it_is_the_baseline(render):
    text = render(make([result(findings=[finding()])]))

    assert "Línea base" in text
    assert "<td>nuevo</td>" not in text and "| nuevo |" not in text


@pytest.mark.parametrize("render", [to_markdown, to_html])
@pytest.mark.parametrize(
    "results",
    [[], [result("acme/*", status=ScanStatus.FAILED, error="HTTP 401")]],
    ids=["nothing selected", "nothing listed"],
)
def test_run_without_analysis_does_not_read_as_clean(render, results):
    text = render(make(results))

    assert "Todos los repositorios están en estado ok" not in text
    assert "no significa" in text.lower() or "no dice nada" in text
    unknown = ("| Producción | - | - | - | - | - | - |", '<span class="value">-</span>')
    assert any(marker in text for marker in unknown)


def test_most_affected_ranks_by_production_severity():
    results = [
        result("acme/many-low", findings=[
            finding("acme/many-low", severity=Severity.LOW, vulnerability_id=f"CVE-{i}")
            for i in range(5)
        ]),
        result("acme/one-critical", findings=[
            finding("acme/one-critical", severity=Severity.CRITICAL)
        ]),
        result("acme/dev-only", findings=[
            finding("acme/dev-only", severity=Severity.CRITICAL, dev=True)
        ]),
        result("acme/clean"),
    ]

    ranked = [t.result.repo for t in make(results).most_affected]

    assert ranked == ["acme/one-critical", "acme/many-low", "acme/dev-only"]


def test_branch_change_is_explained():
    report = make([result(branch="develop")], previous(old()))

    for text in (to_markdown(report), to_html(report)):
        assert "se escaneó la rama develop" in text
        assert "sin actualizar de: main" in text


def test_html_table_can_be_filtered_by_severity_repository_environment_and_new():
    page = to_html(sample())

    for control in ("f-severity", "f-repo", "f-env", "f-new"):
        assert f'id="{control}"' in page
    assert 'data-severity="HIGH" data-repo="acme/web" data-state="new"' in page
    assert 'data-severity="HIGH" data-repo="acme/api" data-state="not_updated"' in page
    assert '<option value="acme/docs" data-note="acme/docs está en estado sin cobertura' in page
    assert '<option value="LOW">' not in page


def test_repository_csv_never_shows_a_zero_for_an_incomplete_scan():
    comparison = compare(
        [
            result("acme/api", status=ScanStatus.FAILED, error="=cmd()"),
            result("acme/clean"),
            result("acme/docs", status=ScanStatus.NO_COVERAGE,
                   uncovered_manifests=("a/package.json", "b/package.json")),
        ],
        previous(old("acme/api")),
    )

    rows = {r["repo"]: r for r in to_repository_rows(tally_repositories(comparison))}

    assert all(tuple(r) == REPOSITORY_COLUMNS for r in rows.values())
    counts = ("findings", "production_findings", "new_findings", "not_updated_findings")
    assert [rows["acme/api"][c] for c in counts] == ["", "", "", "1"]
    assert [rows["acme/clean"][c] for c in counts] == ["0", "0", "0", "0"]
    assert [rows["acme/docs"][c] for c in counts] == ["", "", "", "0"]
    assert rows["acme/api"]["status"] == "failed"
    assert rows["acme/api"]["error"] == "'=cmd()"
    assert rows["acme/docs"]["uncovered_manifests"] == "a/package.json; b/package.json"
