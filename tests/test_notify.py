"""The notification steps as the workflow runs them, with GitHub and Resend replaced."""

import io
import json
from datetime import UTC, datetime, timedelta
from email.message import Message
from urllib.error import HTTPError

import pytest
from builders import NOW, TODAY, YESTERDAY, finding

from rc_triage import __main__ as cli
from rc_triage import ci
from rc_triage.adapters import github_issues, http, resend
from rc_triage.adapters.github_issues import RateLimitError
from rc_triage.adapters.previous_file import load_previous
from rc_triage.core.compare import compare
from rc_triage.core.issue_plan import ExistingIssue
from rc_triage.core.issue_targets import RepositorySettings
from rc_triage.models import ScannerInfo, ScanResult, ScanStatus, Severity, StepError
from rc_triage.outputs import write_outputs

TOKEN = "dummy-owner-token"
KEY = "dummy-resend-key"
CONFIG = """owners:
  - name: acme
    token_env: TOKEN_ACME
notifications:
  assignee: me
  sender: triage@example.invalid
  recipients: [you@example.invalid]
"""


class FakeGitHub:
    """The issues of each repository, kept in memory across runs."""

    def __init__(self):
        self.repositories, self.log = {}, []
        self.failures, self.list_failures, self.unassignable = {}, {}, set()

    def __call__(self, repo, token):
        assert (repo.owner, token) == ("acme", TOKEN)
        return FakeRepository(self, str(repo))

    def issues(self, repo="acme/web"):
        return self.repositories.setdefault(repo, {})

    def calls(self, repo="acme/web"):
        return [call for name, call in self.log if name == repo]


class FakeRepository:
    def __init__(self, github, repo):
        self.github, self.repo = github, repo

    def settings(self):
        self._called("check")
        return RepositorySettings(private=True, has_issues=True)

    def list_issues(self):
        if error := self.github.list_failures.get(self.repo):
            raise error
        self._called("list")
        return tuple(self.github.issues(self.repo).values())

    def ensure_label(self, name, **_):
        self._called("label")

    def create(self, fields):
        return self._write("create", len(self.github.issues(self.repo)) + 1, fields)

    def update(self, number, fields):
        return self._write("update", number, fields)

    def _called(self, call):
        self.github.log.append((self.repo, call))

    def _write(self, action, number, fields):
        if error := self.github.failures.get(self.repo):
            raise error
        self._called(f"{action} {number}")
        issues = self.github.issues(self.repo)
        old = issues.get(number)
        # GitHub ignores an assignee it cannot assign.
        assignees = fields.get("assignees", old.assignees if old else ())
        issues[number] = ExistingIssue(
            number,
            fields["title"],
            fields["body"],
            fields.get("state", "open" if old is None or old.is_open else "closed") == "open",
            tuple(fields.get("labels", old.labels if old else ())),
            () if self.repo in self.github.unassignable else tuple(assignees),
        )
        return issues[number]


class Job:
    def __init__(self, root, monkeypatch):
        self.root, self.monkeypatch = root, monkeypatch
        self.github, self.emails, self.email_error = FakeGitHub(), [], None
        self.state = None  # What the reports branch holds between runs.
        self.runs, self.previous = 0, None
        self.day = TODAY  # In the configured time zone, as the email step sees it.
        self.real_today = ci._today
        monkeypatch.setattr(ci, "_today", lambda _: self.day)
        (root / "config.yaml").write_text(CONFIG, "utf-8")
        monkeypatch.setattr(ci, "GitHubIssues", self.github)
        monkeypatch.setattr(ci, "send_email", self._send)
        monkeypatch.delenv("REPORTS_TOKEN", raising=False)
        monkeypatch.setenv("TOKEN_ACME", TOKEN)
        monkeypatch.setenv("RESEND_API_KEY", KEY)

    def _send(self, payload, *, api_key, idempotency_key):
        assert api_key == KEY
        if self.email_error:
            raise self.email_error
        self.emails.append((json.loads(payload), idempotency_key))

    def new_run(self, *results):
        """A fresh machine with the given scan results and the stored state."""
        self.runs += 1
        self.folder = self.root / f"run-{self.runs}"
        results = results or (ScanResult("acme/web", ScanStatus.OK, NOW, "main"),)
        write_outputs(
            compare(results, self.previous), (), scanner=ScannerInfo("1", "2026-01-15"),
            generated_at=NOW, severity_min=Severity.MEDIUM, directory=self.folder / "out",
        )
        self.previous = load_previous(self.folder / "out" / "findings.json")
        (self.folder / "reports" / ".git").mkdir(parents=True)
        if self.state is not None:
            (self.folder / "reports" / "notifications.json").write_text(self.state, "utf-8")
        for variable, name in (("GITHUB_OUTPUT", "output"), ("GITHUB_STEP_SUMMARY", "summary")):
            self.monkeypatch.setenv(variable, str(self.folder / name))

    def command(self, name, *extra, apply=True):
        arguments = [name, "--repository", "me/central", "--output-dir", str(self.folder / "out"),
                     "--notify-dir", str(self.folder / "notify"),
                     "--config", str(self.root / "config.yaml")]
        if name == "email":
            arguments += ["--workdir", str(self.folder / "reports")]
        return ci.main([*arguments, *(["--apply"] if apply else []), *extra])

    def configure(self, timezone):
        (self.root / "config.yaml").write_text(f"{CONFIG}  timezone: {timezone}\n", "utf-8")

    def next_day(self):
        self.day += timedelta(days=1)

    def email(self):
        """Runs the step and stores the state as the following step would."""
        code = self.command("email")
        if self.read("output").endswith("persist=true\n"):
            self.state = (self.folder / "notify" / "notifications.json").read_text("utf-8")
        return code

    def read(self, name):
        path = self.folder / name
        return path.read_text("utf-8") if path.exists() else ""


@pytest.fixture
def job(tmp_path, monkeypatch):
    return Job(tmp_path, monkeypatch)


def ok(*findings, repo="acme/web"):
    return ScanResult(repo, ScanStatus.OK, NOW, "main", findings=findings)


def failed(repo="acme/web", error="git clone: código 128"):
    return ScanResult(repo, ScanStatus.FAILED, NOW, error=error)


def at(moment):
    """A clock stopped at that moment."""

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment

    return Clock


def subjects(job):
    return [email["subject"] for email, _ in job.emails]


def test_life_of_a_finding_across_days(job):
    # First time: one issue and one summary.
    job.new_run(ok(finding()))
    assert job.command("issues") == 0 and job.email() == 0
    assert job.github.calls() == ["check", "list", "label", "create 1"]
    assert "Primer resumen" in job.emails[0][0]["text"]
    assert "https://github.com/acme/web/issues/1" in job.emails[0][0]["text"]

    # Next day without changes: no write to the API, and the email is sent anyway.
    job.github.log.clear()
    job.next_day()
    job.new_run(ok(finding()))
    assert job.command("issues") == 0 and job.email() == 0
    assert job.github.calls() == ["check", "list"] and len(job.emails) == 2
    assert json.loads(job.state)["sent_on"] == "2026-01-16"
    assert "https://github.com/acme/web/issues/1" in job.emails[-1][0]["text"]

    # The repository fails: the finding is kept, the issue is not touched, the email says so.
    job.github.log.clear()
    job.next_day()
    job.new_run(failed())
    assert job.command("issues") == 0 and job.email() == 0
    assert job.github.log == [] and job.github.issues()[1].is_open
    assert "su análisis falló: acme/web" in job.read("summary")
    assert "acme/web [nuevo]: git clone" in job.emails[-1][0]["text"]

    # Resolved: the issue closes and the email reports it.
    job.next_day()
    job.new_run(ok())
    assert job.command("issues") == 0 and job.email() == 0
    assert not job.github.issues()[1].is_open
    assert json.loads(job.state)["findings"] == []

    # Back again: same issue, new once more.
    job.github.log.clear()
    job.next_day()
    job.new_run(ok(finding()))
    assert job.command("issues") == 0 and job.email() == 0
    assert job.github.calls() == ["check", "list", "label", "update 1"]
    assert len(job.github.issues()) == 1 and job.github.issues()[1].is_open

    assert subjects(job) == [
        "rc-triage 2026-01-15: 1 repositorio por actualizar",
        "rc-triage 2026-01-16: 1 repositorio por actualizar",
        "rc-triage 2026-01-17: 1 repositorio por actualizar, 1 fallo",
        "rc-triage 2026-01-18: todo al día, 1 resuelto",
        "rc-triage 2026-01-19: 1 repositorio por actualizar, 1 hallazgo nuevo",
    ]
    assert [key for _, key in job.emails] == [
        f"rc-triage/daily/2026-01-{day}" for day in range(15, 20)
    ]


def test_one_email_per_day_and_a_skipped_run_writes_nothing(job):
    job.new_run(ok(finding()))
    job.email()
    stored = job.state

    # Later runs of the same day: resolved, new and failed, none of them is emailed or stored.
    for results in (ok(), ok(finding(vulnerability_id="CVE-2")), failed()):
        job.new_run(results)
        assert job.email() == 0
        assert job.read("output") == "" and job.state == stored
        assert not (job.folder / "notify" / "notifications.json").exists()
        assert "El correo del 2026-01-15 ya se envió" in job.read("summary")

    assert len(job.emails) == 1


def test_skipped_run_does_not_erase_what_the_next_email_must_report(job):
    job.new_run(ok(finding()))
    job.email()
    job.new_run(ok())
    job.email()  # Skipped: the resolution has not been reported yet.
    job.next_day()
    job.new_run(ok())

    assert job.email() == 0

    assert subjects(job)[-1] == "rc-triage 2026-01-16: todo al día, 1 resuelto"


def test_finding_that_left_and_returned_between_two_emails_is_not_new(job):
    job.new_run(ok(finding()))
    job.email()
    job.new_run(ok())
    job.email()
    job.next_day()
    job.new_run(ok(finding()))  # New for the dataset.

    assert job.email() == 0

    assert subjects(job)[-1] == "rc-triage 2026-01-16: 1 repositorio por actualizar"


def test_move_to_production_is_new(job):
    job.new_run(ok(finding(dev=True)))
    job.email()
    job.next_day()
    job.new_run(ok(finding(dev=False)))
    job.email()

    assert subjects(job)[-1].endswith(", 1 hallazgo nuevo")


def test_email_that_fails_is_sent_by_a_later_run_of_the_same_day(job):
    job.new_run(ok(finding()))
    job.email_error = StepError("API de Resend: HTTP 500")

    assert job.email() == 1

    assert job.state is None and job.read("output") == ""
    assert "No se envió el correo" in job.read("summary")
    job.email_error = None
    job.new_run(ok(finding()))
    assert job.email() == 0
    assert "Primer resumen" in job.emails[0][0]["text"]


def test_failed_email_writes_nothing_and_the_next_one_reports_everything(job):
    job.new_run(ok(finding()))
    job.email()
    stored = job.state
    job.next_day()
    job.new_run(ok(finding(vulnerability_id="CVE-2")))
    job.email_error = StepError("API de Resend: HTTP 500")

    assert job.email() == 1

    assert job.read("output") == "" and job.state == stored
    assert not (job.folder / "notify" / "notifications.json").exists()
    job.email_error = None
    job.next_day()
    job.new_run(ok(finding(vulnerability_id="CVE-2")))
    assert job.email() == 0
    assert subjects(job)[-1].endswith(", 1 hallazgo nuevo, 1 resuelto")


def test_repeating_a_run_whose_state_was_lost_repeats_the_same_request(job):
    job.new_run(ok(finding()))
    job.email()
    job.state, job.previous = None, None
    job.new_run(ok(finding()))
    job.email()

    assert job.emails[0] == job.emails[1]  # Same body and key: Resend sends it once.


def test_different_email_with_todays_key_fails_without_saving(job):
    """The state of the first send was lost and the results changed: Resend rejects it."""
    job.monkeypatch.setattr(ci, "send_email", resend.send_email)
    requests = []

    class Conflicting:
        def open(self, request, **_):
            requests.append(request)
            body = io.BytesIO(b'{"name": "invalid_idempotent_request"}')
            raise HTTPError(request.full_url, 409, "Conflict", Message(), body)

    job.monkeypatch.setattr(http, "build_opener", lambda *_: Conflicting())
    job.new_run(ok(finding()))

    assert job.email() == 1

    assert len(requests) == 1
    assert requests[0].headers["Idempotency-key"] == "rc-triage/daily/2026-01-15"
    assert job.state is None and job.read("output") == ""
    assert not (job.folder / "notify" / "notifications.json").exists()
    assert "Resend ya recibió un correo distinto con la clave de hoy" in job.read("summary")
    assert "no se envió nada" in job.read("summary")


def test_version_1_state_is_the_last_report_and_leaves_today_open(job):
    previous = {
        "repo": "acme/web", "lockfile": "package-lock.json", "package": "left-pad",
        "vulnerability_id": "CVE-0000-0001",
    }
    job.state = json.dumps(
        {"version": 1, "revision": 7, "findings": [previous], "failures": []}
    )
    job.new_run(ok(finding(), finding(vulnerability_id="CVE-2")))

    assert job.email() == 0

    assert subjects(job) == [
        "rc-triage 2026-01-15: 1 repositorio por actualizar, 1 hallazgo nuevo"
    ]
    stored = json.loads(job.state)
    assert (stored["version"], stored["sent_on"]) == (2, "2026-01-15")
    assert "revision" not in stored and len(stored["findings"]) == 2


def set_clock(job, moment):
    """The email step takes the day from the clock, as in the workflow."""
    job.monkeypatch.setattr(ci, "_today", job.real_today)
    job.monkeypatch.setattr(ci, "datetime", at(moment))


@pytest.mark.parametrize(
    "zone, moment, day",
    [
        (None, datetime(2026, 12, 2, 23, 30, tzinfo=UTC), "2026-12-02"),
        (None, datetime(2026, 12, 3, 0, 30, tzinfo=UTC), "2026-12-03"),
        ("America/New_York", datetime(2026, 12, 3, 4, 30, tzinfo=UTC), "2026-12-02"),
        ("America/New_York", datetime(2026, 12, 3, 5, 30, tzinfo=UTC), "2026-12-03"),
        # Daylight saving time: the same hour is already the next day in summer.
        ("Europe/Madrid", datetime(2026, 1, 15, 22, 30, tzinfo=UTC), "2026-01-15"),
        ("Europe/Madrid", datetime(2026, 7, 15, 22, 30, tzinfo=UTC), "2026-07-16"),
    ],
)
def test_email_step_takes_the_day_of_the_configured_zone(job, zone, moment, day):
    if zone:
        job.configure(zone)
    set_clock(job, moment)
    job.new_run(ok(finding()))

    assert job.email() == 0

    assert job.emails[0][1] == f"rc-triage/daily/{day}"
    assert json.loads(job.state)["sent_on"] == day


def test_one_email_per_day_of_the_configured_zone(job):
    job.configure("America/New_York")
    # 18:00 and 21:00 of 2 December there, already two dates in UTC; then the following morning.
    for moment in (
        datetime(2026, 12, 2, 23, 0, tzinfo=UTC),
        datetime(2026, 12, 3, 2, 0, tzinfo=UTC),
        datetime(2026, 12, 3, 14, 0, tzinfo=UTC),
    ):
        set_clock(job, moment)
        job.new_run(ok(finding()))
        assert job.email() == 0

    assert [key for _, key in job.emails] == [
        "rc-triage/daily/2026-12-02", "rc-triage/daily/2026-12-03"
    ]


@pytest.mark.parametrize(
    "content",
    [None, "owners: [", CONFIG + "  timezone: Mars/Olympus\n", "owners:\n  - name: acme\n"],
    ids=["missing", "yaml", "timezone", "no-notifications"],
)
def test_configuration_that_cannot_be_read_sends_nothing_under_any_day(job, content):
    """The day comes from the configuration: there is none to fall back on."""
    path = job.root / "config.yaml"
    path.unlink() if content is None else path.write_text(content, "utf-8")
    job.monkeypatch.setattr(ci, "_today", lambda _: pytest.fail("no day without configuration"))
    job.new_run(ok(finding()))

    assert job.email() == 1

    assert job.emails == [] and job.read("output") == ""
    assert "No se envió el correo" in job.read("summary")


@pytest.mark.parametrize(
    "content",
    ["", "{", "[]", '{"version": 9}',
     '{"version": 2, "sent_on": "hoy", "findings": [], "failures": []}'],
)
def test_unreadable_state_stops_the_email(job, content):
    job.state = content
    job.new_run(ok(finding()))

    assert job.email() == 1

    assert job.emails == [] and job.read("output") == ""
    assert "No se envió el correo" in job.read("summary")


def test_email_needs_the_fetched_branch_to_know_what_was_sent(job):
    job.new_run(ok(finding()))
    (job.folder / "reports" / ".git").rmdir()

    assert job.email() == 1

    assert job.emails == [] and job.read("output") == ""


@pytest.mark.parametrize("value", ["", "PENDIENTE", "  pendiente "])
def test_unfilled_key_fails_only_when_todays_email_is_due(job, value):
    job.monkeypatch.setenv("RESEND_API_KEY", value)
    job.new_run(ok(finding()))

    assert job.email() == 1
    assert job.emails == [] and "RESEND\\_API\\_KEY" in job.read("summary")

    job.monkeypatch.setenv("RESEND_API_KEY", KEY)
    job.email()
    job.monkeypatch.setenv("RESEND_API_KEY", value)
    job.new_run(ok(finding()))
    assert job.email() == 0
    job.next_day()
    job.new_run(ok(finding()))
    assert job.email() == 1


def test_email_step_needs_no_github_token(job):
    job.monkeypatch.delenv("TOKEN_ACME")
    job.new_run(ok(finding()))

    assert job.email() == 0


def test_issues_that_fail_do_not_stop_the_email(job):
    job.github.failures = {
        "acme/api": StepError("API de GitHub: HTTP 422 al crear la issue")
    }
    job.new_run(ok(finding(repo="acme/api"), repo="acme/api"), ok(finding()))

    assert job.command("issues") == 1

    # The other repository was still handled.
    assert [i.title for i in job.github.issues().values()] == [
        "Dependencias vulnerables en web (acme)"
    ]
    assert job.github.issues("acme/api") == {}
    assert "HTTP 422" in job.read("summary")
    assert job.email() == 0
    assert "https://github.com/acme/web/issues/1" in job.emails[0][0]["text"]
    assert "https://github.com/acme/api/issues" not in job.emails[0][0]["text"]


def test_rate_limit_stops_the_remaining_issues_of_that_token(job):
    job.github.failures = {"acme/api": RateLimitError("API de GitHub: límite de uso")}
    job.new_run(ok(finding(repo="acme/api"), repo="acme/api"), ok(finding()))

    assert job.command("issues") == 1

    assert job.github.issues() == {} and job.github.calls() == []
    assert "Pendientes para la siguiente ejecución: acme/api, acme/web" in job.read("summary")


def test_listing_that_fails_still_leaves_the_email_possible(job):
    job.github.list_failures = {
        "acme/web": StepError("API de GitHub: HTTP 500 al listar las issues")
    }
    job.new_run(ok(finding()))

    assert job.command("issues") == 1
    assert "HTTP 500 al listar las issues" in job.read("summary")
    assert job.github.issues() == {}
    assert job.email() == 0


def test_duplicate_marker_fails_visibly(job):
    job.new_run(ok(finding()))
    job.command("issues")
    first = job.github.issues()[1]
    job.github.issues()[2] = ExistingIssue(2, first.title, first.body, True, first.labels)
    job.github.log.clear()

    assert job.command("issues") == 1

    assert job.github.calls() == ["check", "list"]
    assert "acme/web#1, acme/web#2" in job.read("summary")


def test_dropped_assignee_is_reported(job, capsys):
    job.github.unassignable = {"acme/web"}
    job.new_run(ok(finding()))

    assert job.command("issues") == 0

    assert "no asignó la issue acme/web#1 a me" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["issues", "email"])
def test_without_apply_nothing_leaves_the_machine(job, name):
    job.new_run(ok(finding()))

    assert job.command(name, apply=False) == 1

    assert job.github.log == [] and job.emails == []
    assert "rc-triage notify" in job.read("summary")


def test_issues_step_needs_the_token_of_the_owner(job):
    job.monkeypatch.delenv("TOKEN_ACME")
    job.new_run(ok(finding()))

    assert job.command("issues") == 1
    assert job.github.log == []
    assert "TOKEN\\_ACME" in job.read("summary")  # Escaped for Markdown.


def test_state_is_not_stored_in_a_public_repository(job):
    job.monkeypatch.setattr(ci, "is_private_repository", lambda *_: False)
    job.monkeypatch.setattr(
        ci, "publish_state", lambda *_, **__: pytest.fail("must not push")
    )

    assert ci.main(
        ["state", "--apply", "--repository", "me/central", "--workdir", "w", "--notify-dir", "n"]
    ) == 1


def test_no_secret_appears_in_anything_the_real_adapters_write(job, monkeypatch, capsys):
    """The real GitHub and Resend adapters against a server that rejects everything."""
    monkeypatch.setattr(ci, "GitHubIssues", github_issues.GitHubIssues)
    monkeypatch.setattr(ci, "send_email", resend.send_email)
    requests = []

    class Rejecting:
        def open(self, request, **_):
            requests.append(request)
            raise OSError(f"{request.unredirected_hdrs}")

    monkeypatch.setattr(http, "build_opener", lambda *_: Rejecting())
    monkeypatch.setattr(resend.time, "sleep", lambda _: None)
    job.new_run(ok(finding()))

    assert job.command("issues") == 1
    assert job.command("email") == 1

    assert requests
    printed = capsys.readouterr()
    written = "".join(p.read_text("utf-8") for p in job.folder.rglob("*") if p.is_file())
    for secret in (TOKEN, KEY):
        assert secret not in printed.out + printed.err + written


def preview(job, *extra):
    return cli.main(
        ["notify", "--output-dir", str(job.folder / "out"),
         "--config", str(job.root / "config.yaml"),
         "--preview-dir", str(job.folder / "preview"), *extra]
    )


def test_dry_run_writes_the_issues_and_the_email_without_keys(job, capsys):
    for name in ("TOKEN_ACME", "RESEND_API_KEY"):
        job.monkeypatch.delenv(name)
    job.new_run(
        ok(finding()),
        ok(finding(repo="acme/api"), repo="acme/api"),
        failed(repo="acme/broken"),
    )

    assert preview(job, "--repository", "me/central", "--date", "2026-12-02") == 0

    folder = job.folder / "preview"
    assert sorted(p.name for p in (folder / "issues").iterdir()) == [
        "acme__api.md", "acme__web.md"
    ]
    assert "CVE-0000-0001" in (folder / "issues" / "acme__web.md").read_text("utf-8")
    email = (folder / "email.txt").read_text("utf-8")
    assert "Para: you@example.invalid" in email and "Primer resumen" in email
    assert "Asunto: rc-triage 2026-12-02: 2 repositorios por actualizar" in email
    assert (folder / "email.html").read_text("utf-8").startswith("<!DOCTYPE html>")
    stored = json.loads((folder / "notifications.json").read_text("utf-8"))
    assert (stored["version"], stored["sent_on"]) == (2, "2026-12-02")
    printed = capsys.readouterr().out
    assert "no se llamó a GitHub ni a Resend" in printed
    assert "Issues: 2, cada una en su repositorio afectado" in printed
    assert "con el token de su dueño" in printed and "en el que no lo cumpla" in printed
    assert "para acme/api: " in printed and "para acme/web: " in printed
    assert "porque su análisis falló: acme/broken." in printed
    assert "--date 2026-12-03" in printed
    assert job.github.log == [] and job.emails == []


@pytest.mark.parametrize(
    "zone, day",
    [(None, "2026-12-03"), ("America/New_York", "2026-12-02"), ("Asia/Tokyo", "2026-12-03")],
)
def test_dry_run_defaults_to_today_in_the_configured_zone(job, zone, day):
    if zone:
        job.configure(zone)
    job.new_run(ok(finding()))
    job.monkeypatch.setattr(cli, "datetime", at(datetime(2026, 12, 3, 4, 0, tzinfo=UTC)))

    assert preview(job) == 0

    email = (job.folder / "preview" / "email.txt").read_text("utf-8")
    assert f"Asunto: rc-triage {day}: " in email


@pytest.mark.parametrize(
    "extra", [("--date", TODAY.isoformat()), ()], ids=["with-date", "today"]
)
def test_dry_run_says_why_no_email_would_be_sent_that_day(job, capsys, extra):
    job.new_run(ok(finding()))
    job.email()
    (job.root / "state.json").write_text(job.state, "utf-8")
    job.monkeypatch.setattr(cli, "datetime", at(NOW))

    assert preview(job, "--state", str(job.root / "state.json"), *extra) == 0

    printed = capsys.readouterr().out
    assert "no se enviaría ninguno" in printed
    assert "el del 2026-01-15 ya se envió" in printed
    assert not (job.folder / "preview" / "email.txt").exists()
    assert not (job.folder / "preview" / "notifications.json").exists()


@pytest.mark.parametrize("day", [TODAY, YESTERDAY])
def test_dry_run_of_another_day_compares_with_the_state(job, day):
    job.new_run(ok(finding()))
    job.day = day - timedelta(days=1)
    job.email()
    (job.root / "state.json").write_text(job.state, "utf-8")
    job.new_run(ok(finding(), finding(vulnerability_id="CVE-2")))

    options = ["--state", str(job.root / "state.json"), "--date", day.isoformat()]
    assert preview(job, *options) == 0

    email = (job.folder / "preview" / "email.txt").read_text("utf-8")
    assert f"rc-triage {day}: 1 repositorio por actualizar, 1 hallazgo nuevo" in email


def test_dry_run_reads_a_version_1_state(job):
    job.new_run(ok(finding()))
    state = {"version": 1, "revision": 1, "findings": [], "failures": []}
    (job.root / "state.json").write_text(json.dumps(state), "utf-8")

    assert preview(job, "--state", str(job.root / "state.json")) == 0

    assert "1 hallazgo nuevo" in (job.folder / "preview" / "email.txt").read_text("utf-8")


def test_state_written_by_the_dry_run_previews_the_following_day(job, capsys):
    job.new_run(ok(finding()))
    preview(job, "--date", "2026-12-02")
    state = job.folder / "preview" / "notifications.json"

    def following(name, day):
        return cli.main(
            ["notify", "--output-dir", str(job.folder / "out"),
             "--config", str(job.root / "config.yaml"),
             "--preview-dir", str(job.folder / name), "--state", str(state), "--date", day]
        )

    assert following("same", "2026-12-02") == 0
    assert "no se enviaría ninguno" in capsys.readouterr().out
    assert following("next", "2026-12-03") == 0
    email = (job.folder / "next" / "email.txt").read_text("utf-8")
    assert "Resumen diario" in email and "nuevos: 0, resueltos: 0" in email


@pytest.mark.parametrize("value", ["hoy", "20261202", "2026-02-30", ""])
def test_dry_run_rejects_a_date_it_does_not_understand(job, capsys, value):
    job.new_run(ok(finding()))

    with pytest.raises(SystemExit) as stopped:
        preview(job, "--date", value)

    assert stopped.value.code == 2 and "AAAA-MM-DD" in capsys.readouterr().err
    assert not (job.folder / "preview").exists()


@pytest.mark.parametrize("state", ["{", None])
def test_dry_run_rejects_a_state_it_cannot_read(job, state):
    job.new_run(ok(finding()))
    if state is not None:
        (job.root / "state.json").write_text(state, "utf-8")

    assert preview(job, "--state", str(job.root / "state.json")) == 2

    assert not (job.folder / "preview").exists()


def test_dry_run_does_not_mix_with_earlier_files(job):
    job.new_run(ok(finding()))
    (job.folder / "preview").mkdir()
    (job.folder / "preview" / "mine.txt").write_text("keep", "utf-8")

    assert preview(job) == 2

    assert [p.name for p in (job.folder / "preview").iterdir()] == ["mine.txt"]


def test_dry_run_needs_the_notifications_section(job):
    job.new_run(ok(finding()))
    (job.root / "config.yaml").write_text("owners:\n  - name: acme\n", "utf-8")

    with pytest.raises(SystemExit):
        preview(job)
