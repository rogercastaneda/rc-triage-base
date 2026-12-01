"""Checks on the workflow files themselves: pinning and which step receives which credential."""

import re
from pathlib import Path

import pytest
import yaml

from rc_triage.core.workflow_config import TOKEN_SLOTS

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github").rglob("*.y*ml"))
MAIN = ROOT / ".github" / "workflows" / "rc-triage.yml"
_USES_LINE = re.compile(r"^\s*(?:-\s*)?[\"']?uses[\"']?\s*:", re.MULTILINE)
_PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+")
_EXPRESSION = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
# Each slot reads the secret of its own name unless a repository variable names another one.
_SLOTS = {
    slot: f"${{{{ secrets[vars.{slot}_SECRET || '{slot}'] }}}}" for slot in TOKEN_SLOTS
}
_EMAIL_KEY = "${{ secrets.RESEND_API_KEY }}"
_CONFIG_VARIABLE = "${{ vars.RC_TRIAGE_CONFIG }}"
_CONFIG_FILE = '"$RUNNER_TEMP/config.yaml"'


def document():
    return yaml.safe_load(MAIN.read_text("utf-8"))


def job():
    jobs = document()["jobs"]
    assert list(jobs) == ["scan"]
    return jobs["scan"]


def step(command):
    found = [s for s in job()["steps"] if f"rc_triage.ci {command} " in s.get("run", "")]
    assert len(found) == 1
    return found[0]


def uses_values(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses":
                yield value
            yield from uses_values(value)
    elif isinstance(node, list):
        for item in node:
            yield from uses_values(item)


def test_there_is_a_workflow_to_check():
    assert MAIN in WORKFLOWS


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_by_commit_with_its_version(path):
    text = path.read_text("utf-8")
    lines = [line for line in text.splitlines() if _USES_LINE.match(line)]

    # Both counts must agree, so that no other YAML spelling escapes the line check.
    assert len(lines) == len(list(uses_values(yaml.safe_load(text))))
    for line in lines:
        assert _PINNED.fullmatch(line.split("uses:", 1)[1].strip()), line


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_compromised_trivy_actions_are_not_used(path):
    used = " ".join(uses_values(yaml.safe_load(path.read_text("utf-8")))).lower()

    assert "trivy" not in used


def test_runs_daily_away_from_the_top_of_the_hour_and_by_hand():
    """Any daily time: each user chooses their own."""
    triggers = document()[True]  # YAML 1.1 reads the key "on" as a boolean.

    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert triggers["workflow_dispatch"] is None
    (schedule,) = triggers["schedule"]
    assert list(schedule) == ["cron"]
    minute, hour, *calendar = schedule["cron"].split()
    # Plain numbers: a list, a range or a step would run more than once a day.
    assert int(minute) in range(1, 60) and int(hour) in range(24)
    assert calendar == ["*", "*", "*"]


def test_permissions_are_only_what_publishing_needs():
    """Issues are written with the tokens of the owners, not with the one of the workflow."""
    assert document()["permissions"] == {}
    assert job()["permissions"] == {"contents": "write"}


def test_runs_do_not_overlap_and_have_a_time_limit():
    assert document()["concurrency"]["cancel-in-progress"] is False
    assert document()["concurrency"]["group"]
    assert 0 < job()["timeout-minutes"] <= 60


def test_checkout_does_not_keep_the_credentials():
    checkout = [s for s in job()["steps"] if s.get("uses", "").startswith("actions/checkout@")]

    assert [s["with"]["persist-credentials"] for s in checkout] == [False]
    assert "token" not in checkout[0]["with"]


def expressions(word):
    """Every expression of the workflow files that mentions that context, wherever it is."""
    text = "".join(p.read_text("utf-8") for p in WORKFLOWS)
    return sorted(e for e in _EXPRESSION.findall(text) if re.search(rf"\b{word}\b", e))


def test_repository_tokens_reach_only_the_scan_and_issues_steps():
    scan, issues = step("scan"), step("issues")

    assert {k: v for k, v in scan["env"].items() if k != "TRIVY_CACHE_DIR"} == _SLOTS
    assert issues["env"] == _SLOTS
    # Those two steps and the email key, which another test places: no other use of secrets.
    assert expressions("secrets") == sorted([*_SLOTS.values(), *_SLOTS.values(), _EMAIL_KEY])
    assert [s for s in job()["steps"] if _SLOTS.keys() & s.get("env", {}).keys()] == [
        scan, issues
    ]
    assert not _SLOTS.keys() & job()["env"].keys()


def test_variables_are_the_configuration_and_the_names_of_the_token_secrets():
    """The names reach only the steps that read the tokens, the configuration only its step."""
    assert expressions("vars") == sorted(
        [*_SLOTS.values(), *_SLOTS.values(), _CONFIG_VARIABLE]
    )
    assert step("config")["env"] == {"RC_TRIAGE_CONFIG": _CONFIG_VARIABLE}
    assert not any("RC_TRIAGE_CONFIG" in key for key in job()["env"])


def test_every_step_that_needs_the_configuration_reads_the_file_of_the_config_step():
    assert f"rc_triage.ci config --output {_CONFIG_FILE}" in step("config")["run"]
    for command in ("scan", "issues", "email"):
        assert step(command)["run"].count(f" --config {_CONFIG_FILE} ") == 1
    mentions = sum(s.get("run", "").count("config.yaml") for s in job()["steps"])
    assert mentions == 4


def test_configuration_is_checked_before_scanning_in_a_repository_known_to_be_private():
    """The log of the step shows the whole configuration."""
    steps = job()["steps"]
    fetch, config, scan = (steps.index(step(c)) for c in ("fetch", "config", "scan"))

    assert fetch < config < scan
    # It runs only if everything before it succeeded, and the scan only if it did.
    assert "if" not in step("config") and "if" not in step("scan")


def test_workflow_token_reaches_only_the_steps_that_use_the_central_repository():
    token = {"REPORTS_TOKEN": "${{ github.token }}"}
    text = MAIN.read_text("utf-8")
    allowed = [step(command) for command in ("fetch", "publish", "state")]

    assert all(s["env"] == token for s in allowed)
    assert text.count("github.token") == len(allowed)
    assert "GITHUB_TOKEN" not in text
    assert not any("TOKEN" in key for key in job()["env"])
    assert "env" not in document()


def test_email_secret_reaches_only_the_email_step():
    text = "".join(p.read_text("utf-8") for p in WORKFLOWS)

    assert step("email")["env"] == {"RESEND_API_KEY": "${{ secrets.RESEND_API_KEY }}"}
    assert text.count("secrets.RESEND_API_KEY") == 1
    assert [s for s in job()["steps"] if "RESEND_API_KEY" in s.get("env", {})] == [step("email")]
    assert not any("RESEND" in key for key in job()["env"])


_SCANNED = "${{ !cancelled() && steps.scan.outputs.publish == 'true' }}"
_PUBLISHED = "${{ !cancelled() && steps.publish.outcome == 'success' }}"
_SENT = "${{ !cancelled() && steps.email.outputs.persist == 'true' }}"


def test_steps_run_in_order():
    commands = ("fetch", "config", "scan", "publish", "issues", "email", "state")
    positions = [job()["steps"].index(step(command)) for command in commands]

    assert positions == sorted(positions)


def test_results_are_published_only_when_the_scan_allows_it():
    assert step("scan")["id"] == "scan"
    assert step("publish")["if"] == _SCANNED
    # No other step may run after a failure, and nothing may hide one.
    assert all(s.get("if") in (None, _SCANNED, _PUBLISHED, _SENT) for s in job()["steps"])
    assert not any("continue-on-error" in s for s in job()["steps"])


def test_nothing_is_notified_unless_the_reports_were_published():
    """Publishing checks that the central repository is private."""
    assert step("publish")["id"] == "publish"
    # The same condition for both, so that a failure of one does not stop the other.
    assert step("issues")["if"] == _PUBLISHED == step("email")["if"]


def test_state_is_stored_whenever_the_email_step_produced_one():
    assert step("email")["id"] == "email"
    assert step("state")["if"] == _SENT


def test_the_workflow_is_what_applies_changes_outside():
    for command in ("issues", "email", "state"):
        assert f"rc_triage.ci {command} --apply " in step(command)["run"]


def test_waiting_for_the_issues_leaves_time_for_the_email():
    assert step("issues")["timeout-minutes"] + step("email")["timeout-minutes"] < job()[
        "timeout-minutes"
    ]


def test_scripts_interpolate_no_expressions():
    assert not any("${{" in s.get("run", "") for s in job()["steps"])


def test_dependencies_come_from_the_lockfile_without_changing_it():
    commands = [s["run"] for s in job()["steps"] if "run" in s]

    assert "uv sync --locked --no-dev --no-install-project" in commands
    assert not any(c.startswith(("uv run", "uv lock", "pip ")) for c in commands)
