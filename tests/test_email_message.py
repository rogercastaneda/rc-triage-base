"""The daily email: pending repositories, short, escaped, without volatile data but the day."""

import json
from datetime import timedelta

import pytest
from builders import NOW, TODAY, YESTERDAY, repository, seen, snapshot

from rc_triage.core.alerts import plan_alerts
from rc_triage.core.compare import identity
from rc_triage.core.email_message import compose_email
from rc_triage.core.links import CentralLinks, issue_url
from rc_triage.core.notification_state import NotificationState
from rc_triage.core.resend_api import email_payload, idempotency_key
from rc_triage.models import FindingState, ScanStatus, Severity

LINKS = CentralLinks("me/central")
NOT_OK = [ScanStatus.FAILED, ScanStatus.PARTIAL, ScanStatus.NO_COVERAGE]


def compose(data, state=None, issues=None, severity_min=Severity.HIGH):
    plan = plan_alerts(data, state, day=TODAY, severity_min=severity_min)
    return compose_email(
        data, plan, severity_min=severity_min, links=LINKS, issues=issues or {}
    )


def after(data):
    """The state left by yesterday's email."""
    return plan_alerts(data, None, day=YESTERDAY, severity_min=Severity.HIGH).after_send


def line(email, repo):
    (found,) = [x for x in email.text.splitlines() if x.startswith(f"- {repo}: ")]
    return found


def listed(email):
    """The repositories of the table, in its order."""
    table = email.text.split("Fallos (")[-1]
    return [x[2:].split(":")[0] for x in table.splitlines() if ". Pendientes: " in x]


def test_initial_summary_counts_per_repository_and_links():
    data = snapshot(
        seen(vulnerability_id="CVE-1", severity=Severity.CRITICAL),
        seen(vulnerability_id="CVE-2"),
        seen(repo="acme/api"),
        seen(repo="acme/dev", dev=True),
    )

    email = compose(data, issues={"acme/web": 4})

    assert email.subject == "rc-triage 2026-01-15: 2 repositorios por actualizar"
    assert "Primer resumen diario" in email.text
    assert "2 repositorios por actualizar, con 3 hallazgos pendientes." in email.text
    assert line(email, "acme/web") == (
        "- acme/web: Por actualizar. Pendientes: 2 (1 CRITICAL, 1 HIGH)."
    )
    assert line(email, "acme/api") == "- acme/api: Por actualizar. Pendientes: 1 (1 HIGH)."
    assert "acme/dev" not in email.text + email.html
    link = "https://github.com/acme/web/issues/4"
    assert link == issue_url("acme/web", 4)
    row = "- acme/web: Por actualizar. Pendientes: 2 (1 CRITICAL, 1 HIGH)."
    assert f"{row}\n  Issue: {link}\n" in email.text
    assert f'<td><a href="{link}" rel="noopener noreferrer">acme/web</a></td>' in email.html
    for url in (LINKS.report, LINKS.published):
        assert url in email.text and url in email.html
    # Only the issue of the repository: the central one keeps none.
    for content in (email.text, email.html):
        assert content.count("/issues") == 1 and "me/central/issues" not in content


def test_first_email_compares_nothing():
    data = snapshot(seen(FindingState.NEW), repositories=[repository(), failing("acme/api")])

    email = compose(data)

    for text in (email.subject, email.text, email.html):
        assert "nuevo" not in text.lower() and "resuelto" not in text.lower()
    assert "<th>Nuevos</th>" not in email.html and "Desde el último correo" not in email.text


def test_definition_says_what_counts():
    email = compose(snapshot(), severity_min=Severity.CRITICAL)

    sentence = (
        "Un hallazgo queda pendiente cuando afecta a una dependencia de producción, tiene "
        "severidad CRITICAL o superior y tiene corrección disponible; un paquete que solo tiene "
        "una versión más nueva no cuenta."
    )
    assert sentence in email.text and sentence in email.html


def failing(name="acme/web", error="git clone: código 128"):
    return repository(name, ScanStatus.FAILED, error=error)


def mixed():
    return snapshot(
        seen(repo="acme/pending"),
        repositories=[
            repository("acme/clean"),
            repository("acme/pending"),
            repository("acme/part", ScanStatus.PARTIAL),
            repository("acme/bare", ScanStatus.NO_COVERAGE),
            failing("acme/broken"),
            failing("other/*", "HTTP 401"),
        ],
    )


@pytest.mark.parametrize("state", [None, after(snapshot())])
def test_only_pending_repositories_are_listed(state):
    email = compose(mixed(), state)

    assert listed(email) == ["acme/pending"]
    assert email.html.count("<tr>") == 2
    assert "<tr><td>acme/pending</td><td>Por actualizar</td>" in email.html
    for name in ("acme/clean", "acme/part", "acme/bare"):
        assert name not in email.text + email.html
    sentence = "Repositorios parciales o sin cobertura: 2."
    assert sentence in email.text and sentence in email.html
    for text in (email.subject, email.text, email.html):
        assert "al día" not in text.lower()


@pytest.mark.parametrize("state", [None, after(snapshot())])
def test_no_table_when_nothing_is_pending(state):
    email = compose(snapshot(), state)

    assert email.subject == "rc-triage 2026-01-15: todo al día"
    assert listed(email) == []
    for tag in ("<table", "<tr>", "<th>"):
        assert tag not in email.html
    assert "acme/web" not in email.text + email.html
    assert "Resueltos en repositorios sin pendientes" not in email.text + email.html


@pytest.mark.parametrize("status", NOT_OK)
def test_run_that_is_not_ok_never_looks_clean(status):
    gone = after(snapshot(seen(repo="acme/clean", package="gone")))
    data = snapshot(repositories=[repository("acme/clean"), repository(status=status)])

    email = compose(data, gone)

    assert "<table" not in email.html
    reason = "Fallos (1):" if status is ScanStatus.FAILED else "parciales o sin cobertura: 1."
    assert reason in email.text
    assert "acme/clean: 1 (gone)" in email.text
    for text in (email.subject, email.text, email.html):
        assert "al día" not in text.lower()


@pytest.mark.parametrize(
    "status, label",
    [
        (ScanStatus.PARTIAL, "Por actualizar (análisis parcial)"),
        (ScanStatus.FAILED, "Por actualizar (sin analizar)"),
        (ScanStatus.NO_COVERAGE, "Por actualizar (sin analizar)"),
    ],
)
def test_pending_repository_still_says_that_the_analysis_was_not_complete(status, label):
    data = snapshot(
        seen(FindingState.NOT_UPDATED), repositories=[repository(status=status)]
    )

    email = compose(data, after(snapshot(seen())))

    assert line(email, "acme/web") == (
        f"- acme/web: {label}. Pendientes: 1 (1 HIGH). Nuevos: -. Resueltos: -."
    )
    assert f"<td>{label}</td>" in email.html
    assert "<td>-</td><td>-</td></tr>" in email.html
    assert "Sin actualizar, vistos en un análisis anterior: 1." in email.text


def test_everything_up_to_date_is_said_only_when_every_repository_is():
    email = compose(snapshot(), after(snapshot()))

    assert email.subject == "rc-triage 2026-01-15: todo al día"
    assert "Todo al día: todos los repositorios" in email.text


@pytest.mark.parametrize(
    "status, subject",
    [
        (ScanStatus.PARTIAL, "0 repositorios por actualizar, 1 sin análisis completo"),
        (ScanStatus.NO_COVERAGE, "0 repositorios por actualizar, 1 sin análisis completo"),
        (ScanStatus.FAILED, "0 repositorios por actualizar, 1 fallo"),
    ],
)
def test_incomplete_run_without_pending_findings_is_not_up_to_date(status, subject):
    data = snapshot(
        repositories=[repository("acme/clean"), repository(status=status)]
    )

    email = compose(data, NotificationState(YESTERDAY, failures=frozenset({"acme/web"})))

    assert email.subject == f"rc-triage 2026-01-15: {subject}"
    assert "No hay hallazgos pendientes en lo que se pudo analizar" in email.text
    assert "Todo al día" not in email.text


def test_run_without_repositories_is_not_up_to_date():
    email = compose(snapshot(repositories=[]))

    assert email.subject == "rc-triage 2026-01-15: ningún repositorio analizado"
    assert "No se analizó ningún repositorio" in email.text
    assert "<table" not in email.html


def test_subject_and_table_report_news_resolutions_and_failures():
    state = after(snapshot(seen(), seen(repo="acme/api", package="gone")))
    data = snapshot(
        seen(),
        seen(FindingState.NEW, repo="acme/new", package="fresh"),
        repositories=[repository(), repository("acme/api"), repository("acme/new"),
                      failing("acme/old", "HTTP 401")],
    )

    email = compose(data, state)

    assert email.subject == (
        "rc-triage 2026-01-15: 2 repositorios por actualizar, 1 hallazgo nuevo, 1 resuelto, "
        "1 fallo"
    )
    assert line(email, "acme/new") == (
        "- acme/new: Por actualizar. Pendientes: 1 (1 HIGH). Nuevos: 1 (fresh). Resueltos: 0."
    )
    assert listed(email) == ["acme/new", "acme/web"]
    assert "<td>1 (fresh)</td>" in email.html
    assert "Desde el último correo: nuevos: 1, resueltos: 1." in email.text
    assert "- acme/old [nuevo]: HTTP 401" in email.text
    assert "Ya no accionables" not in email.text + email.html


def test_findings_no_longer_actionable_are_counted_only_when_there_are_some():
    state = after(snapshot(seen(), seen(repo="acme/removed")))

    email = compose(snapshot(seen(dev=True)), state)

    assert "Ya no accionables: 2." in email.text and "Ya no accionables: 2." in email.html
    assert "resuelto" not in email.subject


def test_pending_repositories_are_ordered_by_news_then_by_severity():
    def critical(repo, state=FindingState.EXISTING):
        return seen(state, repo=repo, severity=Severity.CRITICAL)

    kept = (critical("acme/d-critical"), seen(repo="acme/c-high"),
            seen(FindingState.NOT_UPDATED, repo="acme/e-broken"),
            seen(repo="acme/g-resolved", package="kept"))
    data = snapshot(
        *kept,
        seen(repo="acme/f-new"),
        repositories=[
            repository("acme/c-high"),
            repository("acme/d-critical"),
            failing("acme/e-broken"),
            repository("acme/f-new"),
            repository("acme/g-resolved"),
        ],
    )
    gone = seen(repo="acme/g-resolved", package="gone")
    state = after(snapshot(*kept, gone, repositories=[
        repository("acme/c-high"), repository("acme/d-critical"),
        repository("acme/e-broken"), repository("acme/g-resolved"),
    ]))

    email = compose(data, state)

    assert listed(email) == [
        # News: a new finding, a new failure and a resolution.
        "acme/f-new", "acme/e-broken", "acme/g-resolved",
        # The rest, by severity.
        "acme/d-critical", "acme/c-high",
    ]
    assert "Resueltos en repositorios sin pendientes" not in email.text + email.html


def test_resolved_repositories_without_pending_findings_are_named_after_the_totals():
    gone = [seen(repo="acme/a-one", package="solo")]
    gone += [seen(repo="acme/b-many", package=f"old-{i}") for i in range(5)]
    state = after(snapshot(seen(), *gone))
    data = snapshot(
        seen(),
        repositories=[repository(), repository("acme/a-one"), repository("acme/b-many")],
    )

    email = compose(data, state)

    sentence = (
        "Resueltos en repositorios sin pendientes: acme/b-many: 5 (old-0, old-1, old-2 y 2 más); "
        "acme/a-one: 1 (solo)."
    )
    totals = "Desde el último correo: nuevos: 0, resueltos: 6."
    assert f"{totals}\n\n{sentence}\n\n- acme/web: " in email.text
    assert f"{totals}</p>\n<p>{sentence}</p>\n<table" in email.html
    assert listed(email) == ["acme/web"]


def test_no_long_listing():
    findings = [seen(package=f"pkg-{i:03}", vulnerability_id=f"CVE-{i}") for i in range(200)]
    gone = [seen(package=f"old-{i}", vulnerability_id=f"OLD-{i}") for i in range(5)]

    email = compose(snapshot(*findings), after(snapshot(*gone)))

    assert "Nuevos: 200 (pkg-000, pkg-001, pkg-002 y 197 más)." in email.text
    assert "Resueltos: 5 (old-0, old-1, old-2 y 2 más)." in email.text
    assert "CVE-" not in email.text + email.html
    assert len(email.text) < 1500 and len(email.html) < 3000


def test_most_severe_new_packages_are_named_first():
    findings = [
        seen(package="a", vulnerability_id="1"),
        seen(package="z", vulnerability_id="2", severity=Severity.CRITICAL),
    ]

    assert "Nuevos: 2 (z, a)." in compose(snapshot(*findings), after(snapshot())).text


def test_failures_come_before_the_table_and_new_ones_are_marked():
    data = snapshot(
        seen(),
        repositories=[repository(), failing("acme/known"), failing("acme/new", "HTTP 404")],
    )
    state = NotificationState(YESTERDAY, failures=frozenset({"acme/known"}))

    email = compose(data, state)

    assert "Fallos (2):\n- acme/new [nuevo]: HTTP 404\n- acme/known: git clone" in email.text
    assert email.text.index("Fallos (2)") < email.text.index("- acme/web: ")
    assert email.html.index("Fallos (2)") < email.html.index("<table")
    assert "<strong>acme/new [nuevo]</strong>: HTTP 404" in email.html
    assert email.subject.endswith(", 2 fallos")


def test_failed_owner_is_one_failure_and_its_pending_repositories_are_still_listed():
    data = snapshot(
        seen(FindingState.NOT_UPDATED),
        repositories=[
            failing("acme/*", "token inválido o vencido"),
            failing("acme/web", "no se pudo listar"),
        ]
    )

    email = compose(data)

    assert "Fallos (1):" in email.text
    assert "- acme/* (todo el dueño): token inválido o vencido" in email.text
    assert "no se pudo listar" not in email.text
    assert listed(email) == ["acme/web"]
    assert "- acme/web: Por actualizar (sin analizar). Pendientes: 1 (1 HIGH)." in email.text
    assert email.subject.endswith(", 1 fallo")


def test_incomplete_repositories_are_not_presented_as_clean():
    data = snapshot(repositories=[repository(status=ScanStatus.PARTIAL)])

    assert "no significa que estén limpios" in compose(data).text


def test_third_party_values_are_escaped_in_html():
    hostile = '<img src=x onerror="a()">'
    gone = identity(seen(package="<iframe>\n<b>", vulnerability_id="CVE-9").finding)
    state = NotificationState(YESTERDAY, frozenset({gone}))
    data = snapshot(
        seen(package=hostile),
        repositories=[repository(), failing("acme/old", f"{hostile}\n<script>")],
    )

    email = compose(data, state)

    for tag in ("<img", "<script>", "<iframe>", "<b>"):
        assert tag not in email.html
    assert "&lt;img src=x onerror=&quot;a()&quot;&gt;" in email.html
    assert "&lt;iframe&gt; &lt;b&gt;" in email.html
    assert "\n<script>" not in email.text and "\n<b>" not in email.text


def test_resolved_sentence_escapes_third_party_values():
    gone = identity(seen(package="<iframe>\n<b>", vulnerability_id="CVE-9").finding)

    email = compose(snapshot(), NotificationState(YESTERDAY, frozenset({gone})))

    assert "sin pendientes: acme/web: 1 (&lt;iframe&gt; &lt;b&gt;)." in email.html
    assert "<iframe>" not in email.html and "<b>" not in email.html
    assert "\n<b>" not in email.text


def payload(data, state=None):
    return email_payload("a@example.invalid", ["b@example.invalid"], compose(data, state))


def test_same_results_on_the_same_day_give_the_same_request_whenever_it_is_built():
    def built(moment):
        return payload(snapshot(seen(scanned_at=moment), generated_at=moment))

    assert built(NOW) == built(NOW + timedelta(hours=5))


def test_request_carries_sender_recipients_and_both_formats():
    email = compose(snapshot(seen()))

    body = json.loads(email_payload("a@example.invalid", ("b@example.invalid",), email))

    assert body == {"from": "a@example.invalid", "to": ["b@example.invalid"],
                    "subject": email.subject, "text": email.text, "html": email.html}


def test_idempotency_key_depends_only_on_the_day():
    assert idempotency_key(TODAY) == "rc-triage/daily/2026-01-15"
    assert idempotency_key(YESTERDAY) == "rc-triage/daily/2026-01-14"
