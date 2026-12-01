"""The issues step against a fake GitHub API: one issue in each affected repository, written
with the token of its owner. The real adapter runs; only the network is replaced.
"""

import json
import subprocess
from dataclasses import dataclass, field
from datetime import timedelta
from functools import partial

import pytest
from builders import NOW, TODAY, finding

from rc_triage import ci
from rc_triage.adapters.github_issues import GitHubIssues
from rc_triage.adapters.http import NetworkError, Response
from rc_triage.adapters.previous_file import load_previous
from rc_triage.core.compare import compare
from rc_triage.models import ScannerInfo, ScanResult, ScanStatus, Severity
from rc_triage.outputs import write_outputs

TOKENS = {"TOKEN_ACME": "dummy-acme-token", "TOKEN_GLOBEX": "dummy-globex-token"}
ACME, GLOBEX = TOKENS.values()
CONFIG = """owners:
  - name: acme
    token_env: TOKEN_ACME
  - name: globex
    token_env: TOKEN_GLOBEX
notifications:
  sender: triage@example.invalid
  recipients: [you@example.invalid]
"""
_ROOT = "https://api.github.com/repos/"


@dataclass
class Repository:
    token: str
    settings: dict = field(
        default_factory=lambda: {"private": True, "visibility": "private", "has_issues": True}
    )
    issues: list = field(default_factory=list)  # Pull requests too, as the API lists them.
    # Answer, or exception, instead of the normal one, by operation.
    rejects: dict = field(default_factory=dict)
    page_size: int = 100
    labelled: bool = False


class GitHubApi:
    def __init__(self):
        self.repositories, self.log = {}, []  # Of (repository, operation, token).

    def __call__(self, request):
        path, _, query = request.full_url.removeprefix(_ROOT).partition("?")
        owner, name, *rest = path.split("/")
        full_name = f"{owner}/{name}"
        token = request.unredirected_hdrs["Authorization"].removeprefix("Bearer ")
        operation = _operation(request.get_method(), rest)
        if operation == "list" and "page=2" in query.split("&"):
            operation = "list-more"
        self.log.append((full_name, operation, token))
        repository = self.repositories.get(full_name)
        if repository is None or token != repository.token:
            return _reply(404, {"message": "Not Found"})
        if (answer := repository.rejects.get(operation)) is not None:
            if isinstance(answer, Exception):
                raise answer
            return _reply(answer, {"message": f"no {token}"}) if isinstance(answer, int) else answer
        sent = json.loads(request.data) if request.data else None
        match operation:
            case "repository":
                return _reply(200, repository.settings)
            case "list" | "list-more":
                return self._page(full_name, repository, 2 if operation == "list-more" else 1)
            case "label":
                return _reply(200 if repository.labelled else 404, {})
            case "create-label":
                repository.labelled = True
                return _reply(201, {})
            case "create":
                issue = _stored(len(repository.issues) + 1, **sent)
                repository.issues.append(issue)
                return _reply(201, issue)
            case "update":
                (issue,) = [i for i in repository.issues if i["number"] == int(rest[1])]
                if "labels" in sent:
                    sent["labels"] = [{"name": label} for label in sent["labels"]]
                issue.update(sent)
                return _reply(200, issue)

    def _page(self, full_name, repository, number):
        size = repository.page_size
        page = repository.issues[(number - 1) * size : number * size]
        following = f'<{_ROOT}{full_name}/issues?page={number + 1}>; rel="next"'
        more = len(repository.issues) > number * size
        return _reply(200, page, **({"link": following} if more else {}))

    def operations(self, repo):
        return [operation for name, operation, _ in self.log if name == repo]

    def writes(self):
        reads = ("repository", "list", "list-more", "label")
        return [(name, operation) for name, operation, _ in self.log if operation not in reads]


def _operation(method, rest):
    match method, rest:
        case "GET", []:
            return "repository"
        case "GET", ["issues"]:
            return "list"
        case "GET", ["labels", _]:
            return "label"
        case "POST", ["labels"]:
            return "create-label"
        case "POST", ["issues"]:
            return "create"
        case "PATCH", ["issues", _]:
            return "update"
    raise AssertionError(f"unexpected request: {method} {rest}")


def _reply(status, body, **headers):
    return Response(status, headers, json.dumps(body).encode())


def _stored(number, title="t", body="", state="open", labels=(), assignees=(), **extra):
    return {
        "number": number,
        "title": title,
        "body": body,
        "state": state,
        "labels": [{"name": label} for label in labels],
        "assignees": [{"login": login} for login in assignees],
    } | extra


class Step:
    def __init__(self, root, monkeypatch):
        self.root, self.monkeypatch = root, monkeypatch
        self.api, self.emails, self.runs, self.previous = GitHubApi(), [], 0, None
        (root / "config.yaml").write_text(CONFIG, "utf-8")
        client = partial(GitHubIssues, send=self.api, sleep=lambda _: None)
        monkeypatch.setattr(ci, "GitHubIssues", client)
        monkeypatch.setattr(ci, "send_email", lambda payload, **_: self.emails.append(payload))
        monkeypatch.setattr(ci, "_today", lambda _: TODAY)
        monkeypatch.delenv("REPORTS_TOKEN", raising=False)
        monkeypatch.setenv("RESEND_API_KEY", "dummy-resend-key")
        for variable, token in TOKENS.items():
            monkeypatch.setenv(variable, token)

        def no_gh(*_, **__):
            raise AssertionError("an unattended step must not run gh")

        monkeypatch.setattr(subprocess, "run", no_gh)

    def repository(self, name, **settings):
        token = ACME if name.startswith("acme/") else GLOBEX
        self.api.repositories[name] = Repository(token, **settings)
        return self.api.repositories[name]

    def run(self, *results, moment=NOW):
        """A new run of the workflow with these scan results, up to the issues step."""
        self.runs += 1
        self.folder = self.root / f"run-{self.runs}"
        write_outputs(
            compare(results, self.previous), (), scanner=ScannerInfo("1", "2026-01-15"),
            generated_at=moment, severity_min=Severity.MEDIUM, directory=self.folder / "out",
        )
        self.previous = load_previous(self.folder / "out" / "findings.json")
        self.monkeypatch.setenv("GITHUB_OUTPUT", str(self.folder / "output"))
        self.monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(self.folder / "summary"))
        self.api.log.clear()
        return self._command("issues")

    def email(self):
        """The email step of the same run: its text and HTML."""
        (self.folder / "reports" / ".git").mkdir(parents=True)
        assert self._command("email", "--workdir", str(self.folder / "reports")) == 0
        sent = json.loads(self.emails[-1])
        return sent["text"], sent["html"]

    def _command(self, name, *extra):
        return ci.main(
            [name, "--apply", "--repository", "me/central",
             "--output-dir", str(self.folder / "out"),
             "--notify-dir", str(self.folder / "notify"),
             "--config", str(self.root / "config.yaml"), *extra]
        )

    def summary(self):
        return (self.folder / "summary").read_text("utf-8")

    def everything_written(self):
        return "".join(
            p.read_text("utf-8") for p in self.folder.rglob("*") if p.is_file()
        )


@pytest.fixture
def step(tmp_path, monkeypatch):
    return Step(tmp_path, monkeypatch)


def ok(repo="acme/web", *, findings=None, moment=NOW):
    """By default, with one actionable finding."""
    if findings is None:
        findings = (finding(repo, scanned_at=moment),)
    return ScanResult(repo, ScanStatus.OK, moment, "main", findings=findings)


def clean(repo="acme/web"):
    return ok(repo, findings=())


def failed(repo="acme/web"):
    return ScanResult(repo, ScanStatus.FAILED, NOW, error="git clone: código 128")


def test_issue_is_created_in_the_affected_repository(step):
    web = step.repository("acme/web")
    step.repository("acme/clean")

    assert step.run(ok(), clean("acme/clean")) == 0

    assert step.api.operations("acme/web") == [
        "repository", "list", "label", "create-label", "create"
    ]
    assert step.api.operations("acme/clean") == ["repository", "list"]
    assert {name for name, _, _ in step.api.log} == {"acme/web", "acme/clean"}
    (issue,) = web.issues
    assert issue["body"].startswith("<!-- rc-triage:repo=acme/web -->\n")
    assert issue["labels"] == [{"name": "rc-triage"}]
    assert "| acme/web | acme/web#1 | creada |" in step.summary()


def test_no_duplicate_on_a_second_run_nor_the_next_day(step):
    web = step.repository("acme/web")
    step.run(ok())

    for moment in (NOW, NOW + timedelta(days=1)):
        assert step.run(ok(moment=moment), moment=moment) == 0
        assert step.api.operations("acme/web") == ["repository", "list"]

    assert len(web.issues) == 1


def test_same_issue_is_updated_closed_and_reopened(step):
    web = step.repository("acme/web")
    step.run(ok())

    two = (finding(), finding(vulnerability_id="CVE-2"))
    assert step.run(ok(findings=two)) == 0
    assert step.api.writes() == [("acme/web", "update")]
    assert "CVE-2" in web.issues[0]["body"]

    assert step.run(clean()) == 0
    assert (web.issues[0]["state"], web.issues[0]["state_reason"]) == ("closed", "completed")

    assert step.run(clean()) == 0
    assert step.api.writes() == []

    assert step.run(ok()) == 0
    assert (web.issues[0]["state"], web.issues[0]["state_reason"]) == ("open", "reopened")
    assert len(web.issues) == 1


def test_issue_closed_by_hand_is_reopened_while_findings_remain(step):
    web = step.repository("acme/web")
    step.run(ok())
    web.issues[0]["state"] = "closed"

    assert step.run(ok()) == 0

    assert step.api.writes() == [("acme/web", "update")]
    assert web.issues[0]["state"] == "open" and len(web.issues) == 1


def test_partial_scan_does_not_close_the_issue(step):
    web = step.repository("acme/web")
    step.run(ok())
    partial_scan = ScanResult("acme/web", ScanStatus.PARTIAL, NOW, "main")

    assert step.run(partial_scan) == 0

    assert web.issues[0]["state"] == "open"


@pytest.mark.parametrize(
    "settings",
    [
        {"private": False, "visibility": "public", "has_issues": True},
        {"private": True, "visibility": "internal", "has_issues": True},
        {"has_issues": True},
    ],
    ids=["public", "internal", "unknown"],
)
@pytest.mark.parametrize("had_issue", [False, True])
def test_repository_that_is_not_private_is_never_written(step, capsys, settings, had_issue):
    web, api = step.repository("acme/web"), step.repository("acme/api")
    if had_issue:
        step.run(ok(), ok("acme/api"))
        capsys.readouterr()
    web.settings = settings
    before = json.dumps(web.issues)

    assert step.run(clean() if had_issue else ok(), ok("acme/api")) == 0

    assert step.api.operations("acme/web") == ["repository"]
    assert json.dumps(web.issues) == before and len(api.issues) == 1
    printed = capsys.readouterr().out
    assert "::warning title=Issues::acme/web: no es privado" in printed
    assert "::error" not in printed


def test_public_repository_is_still_in_the_email_without_a_link(step):
    step.repository("acme/web", settings={"private": False, "has_issues": True})
    step.run(ok())

    text, html = step.email()

    assert "- acme/web: Por actualizar. Pendientes: 1 (1 HIGH)." in text
    assert "<tr><td>acme/web</td>" in html
    assert "github.com/acme/web" not in text + html


def test_disabled_issues_are_a_warning(step, capsys):
    step.repository("acme/web", settings={"private": True, "has_issues": False})
    api = step.repository("acme/api")

    assert step.run(ok(), ok("acme/api")) == 0

    assert step.api.operations("acme/web") == ["repository"] and len(api.issues) == 1
    printed = capsys.readouterr().out
    assert "acme/web: tiene las issues desactivadas" in printed and "::error" not in printed


def test_failed_scan_is_skipped_without_failing(step, capsys):
    web = step.repository("acme/web")
    step.repository("acme/api")
    step.run(ok(), ok("acme/api"))
    before = json.dumps(web.issues)
    capsys.readouterr()

    assert step.run(failed(), ok("acme/api")) == 0

    assert step.api.operations("acme/web") == []
    assert json.dumps(web.issues) == before
    printed = capsys.readouterr().out
    assert "::warning title=Issues::Su issue queda como estaba" in printed
    assert "acme/web" in printed and "::error" not in printed


def test_failed_owner_without_a_token_does_not_turn_the_step_red(step, capsys):
    """The usual reason for the failure: its token is missing."""
    step.repository("acme/web")
    step.repository("globex/api")
    step.run(ok(), ok("globex/api"))
    step.monkeypatch.setenv("TOKEN_ACME", "PENDIENTE")
    capsys.readouterr()

    assert step.run(failed("acme/*"), ok("globex/api")) == 0

    assert {name for name, _, _ in step.api.log} == {"globex/api"}
    printed = capsys.readouterr().out
    assert "acme/*, acme/web" in printed and "::error" not in printed


@pytest.mark.parametrize("operation", ["list", "label", "create-label", "create"])
def test_missing_permission_fails_only_that_repository(step, capsys, operation):
    step.repository("acme/api", rejects={operation: 403})
    web = step.repository("acme/web")
    other = step.repository("globex/api")

    assert step.run(ok("acme/api"), ok(), ok("globex/api")) == 1

    assert len(web.issues) == len(other.issues) == 1
    printed = capsys.readouterr()
    (error,) = [x for x in printed.out.splitlines() if x.startswith("::error ")]
    assert "acme/api: API de GitHub: HTTP 403" in error
    assert "el token de TOKEN_ACME" in error and "Issues: Read and write" in error
    assert "TOKEN_GLOBEX" not in error
    everything = printed.out + printed.err + step.everything_written()
    assert not [token for token in TOKENS.values() if token in everything]
    text, _ = step.email()
    assert "https://github.com/acme/web/issues/1" in text
    assert "https://github.com/acme/api/issues" not in text


def test_refused_update_fails_the_step_and_names_the_variable(step, capsys):
    web = step.repository("globex/api")
    step.run(ok("globex/api"))
    web.rejects = {"update": 403}
    capsys.readouterr()

    assert step.run(clean("globex/api")) == 1

    printed = capsys.readouterr().out
    assert "el token de TOKEN_GLOBEX" in printed and "Issues: Read and write" in printed


@pytest.mark.parametrize(
    "answer", [403, 404, 500, 301, NetworkError("TimeoutError")], ids=str
)
def test_nothing_is_written_when_privacy_cannot_be_confirmed(step, capsys, answer):
    step.repository("acme/api", rejects={"repository": answer})
    web = step.repository("acme/web")

    assert step.run(ok("acme/api"), ok()) == 1

    assert step.api.operations("acme/api") == ["repository"] and len(web.issues) == 1
    assert "acme/api: API de GitHub: " in capsys.readouterr().out


def test_pull_requests_are_never_taken_for_the_issue(step):
    marked = "<!-- rc-triage:repo=acme/web -->\nx"
    pull = _stored(1, body=marked, labels=("rc-triage",), pull_request={})
    web = step.repository("acme/web", issues=[dict(pull)])

    assert step.run(ok()) == 0

    assert step.api.writes()[-1] == ("acme/web", "create")
    assert web.issues[0] == pull and [i["number"] for i in web.issues] == [1, 2]

    assert step.run(clean()) == 0
    assert web.issues[0] == pull and web.issues[1]["state"] == "closed"


def test_issue_on_a_later_page_is_found(step):
    others = [_stored(n, body="otra") for n in (1, 2)]
    web = step.repository("acme/web", issues=others, page_size=2)
    step.run(ok())

    assert step.run(ok()) == 0

    assert step.api.operations("acme/web") == ["repository", "list", "list-more"]
    assert len(web.issues) == 3


@pytest.mark.parametrize(
    "answer",
    [500, 403, NetworkError("TimeoutError"), _reply(200, {"message": "x"}), _reply(200, [None])],
    ids=["500", "403", "network", "not-a-list", "bad-item"],
)
def test_nothing_is_created_when_the_listing_is_incomplete(step, answer):
    web = step.repository(
        "acme/web", issues=[_stored(1), _stored(2)], page_size=1,
        rejects={"list-more": answer},
    )
    other = step.repository("globex/api")

    assert step.run(ok(), ok("globex/api")) == 1

    assert step.api.operations("acme/web") == ["repository", "list", "list-more"]
    assert len(web.issues) == 2 and len(other.issues) == 1


def test_each_token_is_used_only_for_the_repositories_of_its_owner(step):
    names = ("acme/api", "acme/web", "globex/api", "globex/web")
    for name in names:
        step.repository(name)

    assert step.run(*map(ok, names)) == 0
    first = list(step.api.log)
    assert step.run(*map(clean, names)) == 0

    used = {(name.partition("/")[0], token) for name, _, token in [*first, *step.api.log]}
    assert used == {("acme", ACME), ("globex", GLOBEX)}


@pytest.mark.parametrize("value", [None, "", "PENDIENTE"])
def test_missing_token_fails_its_repositories_and_never_asks_gh(step, capsys, value):
    step.repository("acme/web")
    other = step.repository("globex/api")
    if value is None:
        step.monkeypatch.delenv("TOKEN_ACME")
    else:
        step.monkeypatch.setenv("TOKEN_ACME", value)

    assert step.run(ok(), ok("globex/api")) == 1

    assert step.api.operations("acme/web") == [] and len(other.issues) == 1
    printed = capsys.readouterr().out
    assert "acme/web: la variable TOKEN_ACME no tiene un token" in printed
    assert "Issues: Read and write" in printed


def test_repository_of_an_owner_that_is_not_configured_gets_no_token(step, capsys):
    assert step.run(ok("initech/web")) == 1

    assert step.api.log == []
    assert "initech/web: su dueño no está en owners" in capsys.readouterr().out


def test_rate_limit_leaves_its_token_pending_and_goes_on_with_the_others(step):
    limit = Response(403, {"retry-after": "3600"}, b"{}")
    step.repository("acme/api", rejects={"list": limit})
    step.repository("acme/web")
    other = step.repository("globex/api")

    assert step.run(ok("acme/api"), ok(), ok("globex/api")) == 1

    assert step.api.operations("acme/web") == [] and len(other.issues) == 1
    assert "Pendientes para la siguiente ejecución: acme/api, acme/web" in step.summary()


def test_issues_kept_earlier_in_the_central_repository_are_not_touched(step):
    step.repository("acme/web")

    assert step.run(ok()) == 0
    assert step.run(clean()) == 0

    assert {name for name, _, _ in step.api.log} == {"acme/web"}


def test_email_links_each_repository_to_its_own_issue(step):
    for name in ("acme/web", "globex/api"):
        step.repository(name)
    step.run(ok(), ok("globex/api"))

    text, html = step.email()

    for name in ("acme/web", "globex/api"):
        link = f"https://github.com/{name}/issues/1"
        assert f"- {name}: Por actualizar. Pendientes: 1 (1 HIGH).\n  Issue: {link}\n" in text
        assert f'<a href="{link}" rel="noopener noreferrer">{name}</a>' in html
    assert "github.com/me/central/issues" not in text + html
    assert "https://github.com/me/central/blob/reports/README.md" in text
