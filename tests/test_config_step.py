"""The workflow step that turns the repository variable into the configuration file."""

from pathlib import Path

import pytest
from builders import finding
from fakes import fake_scanners

from rc_triage import ci
from rc_triage.adapters.config_file import load_config

EXAMPLE = (Path(__file__).parent.parent / "config.example.yaml").read_text("utf-8")
SECRET = "ghp_pasted_by_mistake"
OWNERS = "owners:\n  - name: acme\n    token_env: TOKEN_1\n    include: [web]\n"
MAIL = "notifications:\n  sender: a@example.invalid\n  recipients: [b@example.invalid]\n"


class Step:
    def __init__(self, root, monkeypatch, capsys):
        self.root, self.monkeypatch, self.capsys = root, monkeypatch, capsys
        self.file = root / "temp" / "config.yaml"
        self.printed = ""
        monkeypatch.setenv("GITHUB_OUTPUT", str(root / "output"))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(root / "summary"))

    def run(self, value):
        """With None the variable does not exist."""
        if value is None:
            self.monkeypatch.delenv("RC_TRIAGE_CONFIG", raising=False)
        else:
            self.monkeypatch.setenv("RC_TRIAGE_CONFIG", value)
        code = ci.main(["config", "--output", str(self.file)])
        captured = self.capsys.readouterr()
        self.printed = captured.out + captured.err
        return code

    def summary(self):
        return (self.root / "summary").read_text("utf-8")


@pytest.fixture
def step(tmp_path, monkeypatch, capsys):
    return Step(tmp_path, monkeypatch, capsys)


def test_valid_variable_is_written_as_it_is(step):
    assert step.run(EXAMPLE) == 0

    assert step.file.read_text("utf-8") == EXAMPLE
    assert "Dueños: 2. Zona horaria del correo: UTC." in step.summary()
    # Neither addresses nor repository names.
    for value in ("example.com", "usuario-de-ejemplo", "tienda-de-ejemplo"):
        assert value not in step.printed + step.summary()


def test_variable_with_windows_line_endings_is_readable_by_the_following_steps(step):
    assert step.run((OWNERS + MAIL).replace("\n", "\r\n")) == 0

    assert load_config(step.file).owners[0].name == "acme"


def assert_rejected(step, *expected):
    assert not step.file.exists()
    assert step.printed.startswith(
        "::error title=No se escaneó nada por la variable RC_TRIAGE_CONFIG::"
    )
    for text in expected:
        assert text in step.printed
    assert "## Configuración" in step.summary()
    assert "No se escaneó nada" in step.summary()


@pytest.mark.parametrize("value", [None, "", "   \n\t\n"], ids=["missing", "empty", "blank"])
def test_missing_or_empty_variable_fails(step, value):
    assert step.run(value) == 1

    assert_rejected(step, "la variable RC_TRIAGE_CONFIG no existe o está vacía", "Variables")


@pytest.mark.parametrize(
    "value, reason",
    [
        ("owners: [", "la variable RC_TRIAGE_CONFIG no es YAML válido en la línea 1"),
        ("since: 2026-02-30", "la variable RC_TRIAGE_CONFIG no es YAML válido"),
        ("# Solo un comentario.", "la configuración debe ser un mapa"),
        ("owners: []\n" + MAIL, "owners debe ser una lista"),
        (OWNERS + MAIL + "concurency: 2\n", "claves desconocidas"),
        (OWNERS + MAIL + "  timezone: europe/madrid\n", "notifications.timezone"),
        (OWNERS, "falta la sección notifications"),
    ],
    ids=["yaml", "date", "comment", "owners", "key", "timezone", "no-notifications"],
)
def test_invalid_variable_fails_with_its_reason(step, value, reason):
    assert step.run(value) == 1

    assert_rejected(step, reason)


@pytest.mark.parametrize(
    "line", ["    token_env: TOKEN_ACME\n", "    token_env: TOKEN_6\n", ""],
    ids=["own-name", "sixth", "default"],
)
def test_token_variable_outside_the_slots_fails_naming_the_allowed_ones(step, line):
    assert step.run(f"owners:\n  - name: acme\n{line}{MAIL}") == 1

    # The underscores are escaped in the Markdown summary only.
    assert_rejected(step, "acme", "TOKEN_1, TOKEN_2, TOKEN_3, TOKEN_4, TOKEN_5")
    assert "TOKEN_ACME" not in step.printed


@pytest.mark.parametrize(
    "value",
    [
        f"owners:\n  - name: acme\n    token_env: {SECRET}\n{MAIL}",
        f"owners:\n  - name: acme\n    token_env: [{SECRET}\n{MAIL}",
    ],
    ids=["as-variable-name", "broken-yaml"],
)
def test_secret_pasted_in_the_variable_is_neither_shown_nor_written(step, value):
    assert step.run(value) == 1

    assert_rejected(step)
    assert SECRET not in step.printed + step.summary()
    assert not any(
        SECRET in p.read_text("utf-8") for p in step.root.rglob("*") if p.is_file()
    )


def test_scan_reads_the_file_that_the_step_wrote(step, monkeypatch):
    monkeypatch.setenv("TOKEN_1", "dummy-token")
    fake_scanners(monkeypatch, finding())
    assert step.run(OWNERS + MAIL) == 0

    paths = ["--config", str(step.file), "--output-dir", str(step.root / "out")]

    assert ci.main(["scan", *paths]) == 0
    assert (step.root / "output").read_text("utf-8") == "publish=true\n"


def test_file_to_write_has_no_default(step):
    """A default would overwrite the local configuration."""
    with pytest.raises(SystemExit) as stopped:
        ci.main(["config"])

    assert stopped.value.code == 2
