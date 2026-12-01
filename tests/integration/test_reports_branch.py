"""The reports branch, with the real git against a bare repository in a temporary folder."""

import base64
import json
import os
import shutil
import subprocess
from datetime import timedelta

import pytest
from builders import NOW, TODAY, finding, result
from fakes import fake_scanners

from rc_triage import ci, reports
from rc_triage.adapters.notification_files import save_state
from rc_triage.core.compare import compare
from rc_triage.core.notification_state import NotificationState, StateError
from rc_triage.core.previous import DatasetError
from rc_triage.models import ScannerInfo, Severity, StepError
from rc_triage.outputs import write_outputs

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="requiere git")

PUBLISHED = ["README.md", "findings.csv", "findings.json", "report.html", "report.md",
             "repositories.csv"]
TOKEN = "dummy-token"


def git(directory, *arguments):
    environment = os.environ | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    command = ["git", "-C", str(directory), *identity, *arguments]
    completed = subprocess.run(command, check=True, capture_output=True, text=True, env=environment)
    return completed.stdout.strip()


def commit_to(origin, tmp_path, branch, files):
    """Puts a commit with exactly these files on a new orphan branch of the remote."""
    source = tmp_path / f"seed-{len(list(tmp_path.iterdir()))}"
    source.mkdir()
    git(source, "init", "-q", f"--initial-branch={branch}")
    for name, content in files.items():
        (source / name).write_bytes(content)
    git(source, "add", "-A")
    git(source, "commit", "-qm", "seed")
    git(source, "push", "-q", "--force", origin.as_uri(), branch)


@pytest.fixture
def origin(tmp_path):
    """Like the central repository: it has main and no reports branch."""
    path = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "--initial-branch=main", str(path)], check=True)
    commit_to(path, tmp_path, "main", {"code.txt": b"code"})
    return path


def heads(origin):
    listing = git(origin, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads")
    return dict(line.split() for line in listing.splitlines())


def show(origin, name):
    return git(origin, "show", f"reports:{name}")


def write_run(output, previous, *findings, generated_at=NOW):
    comparison = compare([result(findings=findings)], previous)
    write_outputs(
        comparison,
        (),
        scanner=ScannerInfo("1", "2026-01-15"),
        generated_at=generated_at,
        severity_min=Severity.MEDIUM,
        directory=output,
    )


class Runner:
    """A fresh machine: its own working folders against the same remote."""

    def __init__(self, root, origin, *, token=""):
        self.url, self.token = origin.as_uri(), token
        self.workdir, self.output = root / "reports", root / "out"

    def fetch(self):
        return reports.fetch_previous(self.url, self.workdir, self.output, token=self.token)

    def publish(self):
        return reports.publish_reports(self.url, self.workdir, self.output, token=self.token)


@pytest.fixture
def runner(tmp_path, origin):
    count = iter(range(100))
    return lambda **options: Runner(tmp_path / f"runner-{next(count)}", origin, **options)


def publish_run(runner, *findings, generated_at=NOW):
    machine = runner()
    previous = machine.fetch()
    write_run(machine.output, previous, *findings, generated_at=generated_at)
    return machine.publish()


def test_missing_branch_means_baseline(runner):
    machine = runner()

    assert machine.fetch() is None

    assert not (machine.output / "findings.json").exists()


def test_empty_remote_also_means_baseline(tmp_path):
    empty = tmp_path / "empty.git"
    subprocess.run(["git", "init", "-q", "--bare", str(empty)], check=True)

    assert Runner(tmp_path / "runner", empty).fetch() is None


def test_branch_with_a_similar_name_is_not_the_reports_branch(tmp_path, origin, runner):
    commit_to(origin, tmp_path, "old/reports", {"findings.json": b"{}"})

    assert runner().fetch() is None


def test_remote_that_cannot_be_reached_is_not_a_baseline(tmp_path):
    machine = Runner(tmp_path / "runner", tmp_path / "nowhere.git")

    with pytest.raises(StepError, match="git ls-remote"):
        machine.fetch()

    assert not machine.output.exists() and not machine.workdir.exists()


def test_branch_that_cannot_be_downloaded_is_not_a_baseline(monkeypatch, runner):
    publish_run(runner, finding())

    def broken(*_, **__):
        raise StepError("git clone: código 128")

    monkeypatch.setattr(reports, "clone_branch", broken)
    machine = runner()

    with pytest.raises(StepError):
        machine.fetch()

    assert not machine.output.exists()


def test_branch_without_the_dataset_stops(tmp_path, origin, runner):
    commit_to(origin, tmp_path, "reports", {"README.md": b"# empty"})
    before, machine = heads(origin), runner()

    with pytest.raises(StepError, match="no contiene findings.json"):
        machine.fetch()

    assert not machine.output.exists()
    assert heads(origin) == before


@pytest.mark.parametrize("content", [b"", b"{", b"{}", b'{"findings": []}', b"\xff"])
def test_branch_with_an_invalid_dataset_stops(tmp_path, origin, runner, content):
    commit_to(origin, tmp_path, "reports", {"findings.json": content})
    before, machine = heads(origin), runner()

    with pytest.raises(DatasetError):
        machine.fetch()

    assert not machine.output.exists()
    assert heads(origin) == before


def test_fetch_refuses_to_replace_a_dataset(runner):
    machine = runner()
    machine.output.mkdir(parents=True)
    (machine.output / "findings.json").write_text("mine", "utf-8")

    with pytest.raises(StepError):
        machine.fetch()

    assert (machine.output / "findings.json").read_text("utf-8") == "mine"


def test_first_publication_creates_an_orphan_branch(origin, runner):
    main = heads(origin)["refs/heads/main"]

    commit = publish_run(runner, finding())

    assert heads(origin) == {"refs/heads/main": main, "refs/heads/reports": commit}
    assert git(origin, "rev-list", "--parents", "reports") == commit
    assert git(origin, "ls-tree", "--name-only", "reports").splitlines() == PUBLISHED
    assert show(origin, "README.md") == show(origin, "report.md")


def test_second_publication_goes_on_top_of_the_first(origin, runner):
    first = publish_run(runner, finding(vulnerability_id="CVE-1"))
    machine = runner()

    previous = machine.fetch()
    later = NOW + timedelta(days=1)
    write_run(machine.output, previous, finding(vulnerability_id="CVE-2"), generated_at=later)
    second = machine.publish()

    assert [f.vulnerability_id for f in previous.findings] == ["CVE-1"]
    assert git(origin, "rev-list", "reports").splitlines() == [second, first]
    document = json.loads(show(origin, "findings.json"))
    assert [f["vulnerability_id"] for f in document["resolved"]] == ["CVE-1"]
    assert show(origin, "README.md") == show(origin, "report.md")


def test_other_files_of_the_branch_are_kept(tmp_path, origin, runner):
    seed = runner()
    write_run(seed.output, None, finding())
    dataset = (seed.output / "findings.json").read_bytes()
    commit_to(origin, tmp_path, "reports", {"findings.json": dataset, "notes.txt": b"mine"})

    publish_run(runner, finding())

    assert show(origin, "notes.txt") == "mine"


@pytest.mark.parametrize("already_published", [False, True])
def test_history_that_moved_after_the_fetch_is_not_overwritten(
    origin, runner, already_published
):
    if already_published:
        publish_run(runner, finding())
    late = runner()
    previous = late.fetch()
    other = publish_run(runner, finding(), generated_at=NOW + timedelta(hours=1))
    write_run(late.output, previous, finding())

    with pytest.raises(StepError, match="git push"):
        late.publish()

    assert heads(origin)["refs/heads/reports"] == other


def test_branch_deleted_after_the_fetch_is_not_recreated(origin, runner):
    publish_run(runner, finding())
    machine = runner()
    previous = machine.fetch()
    git(origin, "update-ref", "-d", "refs/heads/reports")
    write_run(machine.output, previous, finding())

    with pytest.raises(StepError, match="git push"):
        machine.publish()

    assert "refs/heads/reports" not in heads(origin)


@pytest.mark.parametrize("missing", ["findings.json", "report.md", "repositories.csv"])
def test_incomplete_results_publish_nothing(origin, runner, missing):
    machine = runner()
    write_run(machine.output, machine.fetch(), finding())
    (machine.output / missing).unlink()
    before = heads(origin)

    with pytest.raises(StepError, match=missing):
        machine.publish()

    assert heads(origin) == before


def test_dataset_that_the_next_run_could_not_read_is_not_published(origin, runner):
    machine = runner()
    write_run(machine.output, machine.fetch(), finding())
    (machine.output / "findings.json").write_text("{}", "utf-8")
    before = heads(origin)

    with pytest.raises(DatasetError):
        machine.publish()

    assert heads(origin) == before


def test_publishing_needs_a_previous_fetch(runner):
    machine = runner()
    write_run(machine.output, None, finding())

    with pytest.raises(StepError):
        machine.publish()


@pytest.mark.parametrize("already_published", [False, True])
def test_token_is_not_stored_in_the_working_folder(runner, already_published):
    if already_published:
        publish_run(runner, finding())
    machine = runner(token=TOKEN)
    write_run(machine.output, machine.fetch(), finding())
    machine.publish()

    encoded = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    stored = (machine.workdir / ".git" / "config").read_text("utf-8")
    assert TOKEN not in stored and encoded not in stored


def test_workflow_commands_keep_the_history_between_runs(tmp_path, origin, monkeypatch):
    """The steps as the workflow calls them. Only GitHub, Resend and the scanners are replaced."""
    (tmp_path / "config.yaml").write_text(
        "owners:\n  - name: acme\n    token_env: TOKEN_ACME\n    include: [web]\n"
        "notifications:\n  sender: a@example.invalid\n  recipients: [b@example.invalid]\n",
        "utf-8",
    )
    emails = []
    monkeypatch.setenv("RESEND_API_KEY", "dummy-key")
    monkeypatch.setattr(ci, "send_email", lambda payload, **_: emails.append(payload))
    monkeypatch.setenv("TOKEN_ACME", "dummy-scan-token")
    monkeypatch.setenv("REPORTS_TOKEN", TOKEN)
    monkeypatch.setattr(ci, "is_private_repository", lambda *_: True)
    monkeypatch.setattr(ci, "_remote_url", lambda _: origin.as_uri())

    def job(name, vulnerability, day):
        monkeypatch.setattr(ci, "_today", lambda _: day)
        summary = tmp_path / f"{name}-summary"
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / f"{name}-output"))
        fake_scanners(monkeypatch, finding(vulnerability_id=vulnerability))
        output = ["--output-dir", str(tmp_path / name / "out")]
        remote = ["--repository", "acme/central", "--workdir", str(tmp_path / name / "reports")]
        assert ci.main(["fetch", *remote, *output]) == 0
        config = ["--config", str(tmp_path / "config.yaml")]
        assert ci.main(["scan", *config, *output]) == 0
        assert ci.main(["publish", *remote, *output]) == 0
        notify = ["--notify-dir", str(tmp_path / name / "notify"), "--apply"]
        assert ci.main(["email", *remote, *output, *notify, *config]) == 0
        persisted = (tmp_path / f"{name}-output").read_text("utf-8").endswith("persist=true\n")
        if persisted:
            assert ci.main(["state", *remote, *notify]) == 0
        return summary.read_text("utf-8")

    assert "línea base" in job("first", "CVE-1", TODAY)
    tomorrow = TODAY + timedelta(days=1)
    second = job("second", "CVE-2", tomorrow)

    assert "nuevos: 1, resueltos: 1" in second
    assert "Publicados en la rama reports" in second
    assert "1 hallazgo nuevo, 1 resuelto" in json.loads(emails[-1])["subject"]
    stored = show(origin, "notifications.json")
    third = job("third", "CVE-3", tomorrow)
    assert "no se envió ningún otro" in third
    assert len(emails) == 2 and show(origin, "notifications.json") == stored
    # Three publications and the state after each of the two emails.
    assert len(git(origin, "rev-list", "reports").splitlines()) == 5
    document = json.loads(stored)
    assert (document["version"], document["sent_on"]) == (2, tomorrow.isoformat())
    assert [f["vulnerability_id"] for f in document["findings"]] == ["CVE-2"]


STATE = NotificationState(TODAY, failures=frozenset({"acme/*"}))


def store_state(machine, state=STATE):
    source = machine.output / "notifications.json"
    save_state(state, source)
    return reports.publish_state(machine.url, machine.workdir, source, token=machine.token)


@pytest.mark.parametrize("already_published", [False, True])
def test_state_goes_on_top_of_the_reports_and_comes_back(origin, runner, already_published):
    if already_published:
        publish_run(runner, finding())
    machine = runner()
    write_run(machine.output, machine.fetch(), finding())
    assert reports.read_notification_state(machine.workdir) is None
    published = machine.publish()

    stored = store_state(machine)

    assert git(origin, "rev-list", "reports").splitlines()[:2] == [stored, published]
    assert git(origin, "ls-tree", "--name-only", "reports").splitlines() == sorted(
        [*PUBLISHED, "notifications.json"], key=str
    )
    following = runner()
    following.fetch()
    assert reports.read_notification_state(following.workdir) == STATE


def test_publishing_reports_keeps_the_stored_state(origin, runner):
    machine = runner()
    write_run(machine.output, machine.fetch(), finding())
    machine.publish()
    store_state(machine)
    before = show(origin, "notifications.json")

    publish_run(runner, finding(vulnerability_id="CVE-2"))

    assert show(origin, "notifications.json") == before


def test_unreadable_state_in_the_branch_is_not_a_first_time(tmp_path, origin, runner):
    seed = runner()
    write_run(seed.output, None, finding())
    dataset = (seed.output / "findings.json").read_bytes()
    commit_to(
        origin, tmp_path, "reports",
        {"findings.json": dataset, "notifications.json": b"{"},
    )
    machine = runner()
    machine.fetch()

    with pytest.raises(StateError):
        reports.read_notification_state(machine.workdir)


def test_state_is_not_read_from_a_folder_that_was_not_fetched(tmp_path):
    with pytest.raises(StepError, match="no está preparada"):
        reports.read_notification_state(tmp_path / "nothing")


@pytest.mark.parametrize("content", [None, "{"])
def test_state_that_the_next_run_could_not_read_is_not_stored(origin, runner, content):
    machine = runner()
    write_run(machine.output, machine.fetch(), finding())
    machine.publish()
    source = machine.output / "notifications.json"
    if content is not None:
        source.write_text(content, "utf-8")
    before = heads(origin)

    with pytest.raises((StepError, StateError)):
        reports.publish_state(machine.url, machine.workdir, source, token="")

    assert heads(origin) == before


def test_state_does_not_overwrite_a_branch_that_moved(origin, runner):
    machine = runner()
    write_run(machine.output, machine.fetch(), finding())
    machine.publish()
    other = publish_run(runner, finding(), generated_at=NOW + timedelta(hours=1))

    with pytest.raises(StepError, match="git push"):
        store_state(machine)

    assert heads(origin)["refs/heads/reports"] == other
