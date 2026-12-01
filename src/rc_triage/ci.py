"""Steps of the GitHub Actions workflow, one command each so that each gets only its credentials."""

import argparse
import json
import os
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from rc_triage import __main__ as cli
from rc_triage.adapters.actions import append_summary, set_output
from rc_triage.adapters.config_file import (
    load_config,
    load_notification_config,
    parse_config_text,
)
from rc_triage.adapters.github import environment_token, is_private_repository
from rc_triage.adapters.github_issues import GitHubIssues
from rc_triage.adapters.notification_files import (
    load_issue_numbers,
    save_issue_numbers,
    save_state,
)
from rc_triage.adapters.resend import send_email
from rc_triage.adapters.snapshot_file import load_snapshot
from rc_triage.adapters.store import write_text
from rc_triage.core.config import ConfigError
from rc_triage.core.day import day_in
from rc_triage.core.escaping import escape_markdown
from rc_triage.core.job import (
    annotation,
    can_publish,
    failed_warning,
    incomplete_warning,
    issues_summary,
    rejected_summary,
    scan_summary,
)
from rc_triage.core.links import BRANCH, CentralLinks
from rc_triage.core.notification_state import STATE_FILE, NotificationState, StateError
from rc_triage.core.previous import DatasetError
from rc_triage.core.wording import timestamp
from rc_triage.core.workflow_config import workflow_notifications
from rc_triage.issues import sync_issues
from rc_triage.mail import notify_by_email
from rc_triage.models import RepoRef, StepError
from rc_triage.outputs import DATASET
from rc_triage.reports import (
    fetch_previous,
    publish_reports,
    publish_state,
    read_notification_state,
)

_CONFIG_ENV = "RC_TRIAGE_CONFIG"
_TOKEN_ENV = "REPORTS_TOKEN"
_KEY_ENV = "RESEND_API_KEY"
_ISSUE_NUMBERS = "issues.json"


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        return arguments.handler(arguments)
    except (StepError, DatasetError, StateError, ConfigError) as error:
        title, failure = arguments.section, arguments.failure
        print(annotation("error", failure, str(error)), flush=True)
        append_summary(f"## {title}\n\n**{failure}.** {escape_markdown(str(error))}")
        return 1


def _config(arguments: argparse.Namespace) -> int:
    """Turns the repository variable into the file that the following steps read. It runs before
    the scan, and writes the file only once the whole text is accepted: a rejected one may hold a
    secret pasted by mistake.
    """
    text = os.environ.get(_CONFIG_ENV, "")
    if not text.strip():
        raise ConfigError(
            f"la variable {_CONFIG_ENV} no existe o está vacía. En Settings → Secrets and "
            "variables → Actions, apartado Variables, créala como variable del repositorio (no "
            "como secreto) con el contenido de config.example.yaml adaptado a tus datos"
        )
    config = parse_config_text(text, source=f"la variable {_CONFIG_ENV}")
    notifications = workflow_notifications(config)
    write_text(text, Path(arguments.output))
    # Neither addresses nor repository names.
    append_summary(
        f"## Configuración\n\nVálida. Dueños: {len(config.owners)}. Zona horaria del correo: "
        f"{escape_markdown(notifications.timezone)}."
    )
    return 0


def _fetch(arguments: argparse.Namespace) -> int:
    # Checked before scanning too: logs and summary name private repositories.
    url, token = _private_remote(arguments.repository)
    previous = fetch_previous(
        url, Path(arguments.workdir), Path(arguments.output_dir), token=token
    )
    if previous is None:
        message = (
            f"La rama {BRANCH} no existe: esta ejecución es la línea base. Si ya habías publicado "
            "reportes, la rama se borró y la historia empieza de nuevo."
        )
        print(annotation("warning", "Línea base", message), flush=True)
    else:
        message = f"Se compara con la ejecución del {timestamp(previous.generated_at)}."
    append_summary(f"## Ejecución anterior\n\n{message}")
    return 0


def _scan(arguments: argparse.Namespace) -> int:
    """Succeeds whenever the results can be published: failed repositories are reported by the
    email. Any other outcome returns the code of `run`, so the job fails.
    """
    run = ["run", "--unattended", "--config", arguments.config]
    try:
        code = cli.main([*run, "--output-dir", arguments.output_dir])
    except SystemExit:  # How argparse rejects the configuration. Results need `run` to return.
        code = 2
    if can_publish(code):
        path = Path(arguments.output_dir) / DATASET
        document = json.loads(path.read_text(encoding="utf-8"))
        append_summary(scan_summary(code, document))
        for warning in (failed_warning(document), incomplete_warning(document)):
            if warning:
                print(warning, flush=True)
    else:
        append_summary(rejected_summary(code))
    # Written last: if anything above fails, the publishing step does not run.
    set_output("publish", "true" if can_publish(code) else "false")
    return 0 if can_publish(code) else code


def _publish(arguments: argparse.Namespace) -> int:
    url, token = _private_remote(arguments.repository)
    commit = publish_reports(
        url, Path(arguments.workdir), Path(arguments.output_dir), token=token
    )
    append_summary(f"## Reportes\n\nPublicados en la rama {BRANCH}, commit {commit[:12]}.")
    return 0


def _issues(arguments: argparse.Namespace) -> int:
    """Gets the tokens of the owners and no other: like the email, the workflow runs it only
    after publishing, which required the central repository to be private. Each affected
    repository is checked here before writing in it.
    """
    _require_apply(arguments)
    central = _repository(arguments.repository)
    numbers = Path(arguments.notify_dir) / _ISSUE_NUMBERS
    config = Path(arguments.config)
    report = sync_issues(
        load_snapshot(Path(arguments.output_dir) / DATASET),
        load_notification_config(config),
        load_config(config).owners,
        links=CentralLinks(str(central)),
        connect=GitHubIssues,
        read_token=environment_token,
        record=lambda found: save_issue_numbers(found, numbers),
    )
    append_summary(issues_summary(report))
    for level, entries in (("warning", report.warnings), ("error", report.errors)):
        if entries:
            print(annotation(level, "Issues", "; ".join(entries)), flush=True)
    return 1 if report.errors else 0


def _email(arguments: argparse.Namespace) -> int:
    """Gets no GitHub token: the workflow runs it only after publishing, which required the
    central repository to be private.
    """
    _require_apply(arguments)
    repo = _repository(arguments.repository)
    notify = Path(arguments.notify_dir)

    def deliver(payload: bytes, key: str) -> None:
        api_key = environment_token(_KEY_ENV)
        if not api_key:
            raise StepError(
                f"la variable {_KEY_ENV} no tiene una clave: está vacía o conserva el valor "
                "provisional"
            )
        send_email(payload, api_key=api_key, idempotency_key=key)

    def save(state: NotificationState) -> None:
        save_state(state, notify / STATE_FILE)
        # Written at once: the next step stores it even if this one fails afterwards.
        set_output("persist", "true")

    # The day depends on it: without a configuration there is no day, and nothing is sent.
    settings = load_notification_config(Path(arguments.config))
    message = notify_by_email(
        load_snapshot(Path(arguments.output_dir) / DATASET),
        settings,
        read_notification_state(Path(arguments.workdir)),
        day=_today(settings.timezone),
        links=CentralLinks(str(repo)),
        issues=load_issue_numbers(notify / _ISSUE_NUMBERS),
        deliver=deliver,
        save=save,
    )
    print(message)
    append_summary(f"## Correo\n\n{escape_markdown(message)}")
    return 0


def _state(arguments: argparse.Namespace) -> int:
    _require_apply(arguments)
    url, token = _private_remote(arguments.repository)
    source = Path(arguments.notify_dir) / STATE_FILE
    commit = publish_state(url, Path(arguments.workdir), source, token=token)
    append_summary(
        f"## Estado de los avisos\n\nGuardado en la rama {BRANCH}, commit {commit[:12]}."
    )
    return 0


def _today(timezone: str) -> date:
    return day_in(datetime.now(UTC), timezone)


def _require_apply(arguments: argparse.Namespace) -> None:
    if not arguments.apply:
        raise StepError(
            "sin --apply no se hace nada fuera de este equipo; para ver lo que se enviaría usa "
            "rc-triage notify"
        )


def _repository(value: str) -> RepoRef:
    try:
        return RepoRef.parse(value)
    except ValueError as error:
        raise StepError(str(error)) from None


def _private_remote(repository: str) -> tuple[str, str]:
    repo = _repository(repository)
    token = environment_token(_TOKEN_ENV)
    if not token:
        raise StepError(f"la variable {_TOKEN_ENV} no tiene un token")
    if not is_private_repository(repo, token):
        raise StepError(f"{repo} no es privado: solo se publica en un repositorio privado")
    return _remote_url(repo), token


def _remote_url(repo: RepoRef) -> str:
    return f"https://github.com/{repo}.git"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m rc_triage.ci", description="Pasos del flujo de GitHub Actions."
    )
    commands = parser.add_subparsers(
        required=True, metavar="{fetch,config,scan,publish,issues,email,state}"
    )

    def option(name: str, **details) -> argparse.ArgumentParser:
        parent = argparse.ArgumentParser(add_help=False)
        parent.add_argument(name, **details)
        return parent

    output = option("--output-dir", required=True, help="carpeta de resultados")
    repository = option("--repository", required=True, help="repositorio central, dueño/nombre")
    workdir = option("--workdir", required=True, help="carpeta para la rama de reportes")
    notify = option("--notify-dir", required=True, help="carpeta de trabajo de los avisos")
    config = option("--config", default="config.yaml", help="por defecto: config.yaml")
    written = option("--output", required=True, help="archivo donde escribir la configuración")
    apply = option(
        "--apply", action="store_true", help="hace los cambios fuera de este equipo"
    )

    def command(name, handler, parents, *, section, failure, help):
        added = commands.add_parser(name, parents=parents, help=help)
        added.set_defaults(handler=handler, section=section, failure=failure)

    reports = {"section": "Reportes", "failure": "No se publicó nada"}
    command("fetch", _fetch, [output, repository, workdir],
            help="trae la ejecución anterior", **reports)
    command("config", _config, [written], section="Configuración",
            failure=f"No se escaneó nada por la variable {_CONFIG_ENV}",
            help=f"valida la variable {_CONFIG_ENV} y la escribe en un archivo")
    command("scan", _scan, [output, config], help="escanea en modo desatendido", **reports)
    command("publish", _publish, [output, repository, workdir],
            help="publica los reportes", **reports)
    command("issues", _issues, [output, repository, notify, config, apply],
            section="Issues", failure="No se actualizaron las issues",
            help="actualiza la issue de cada repositorio afectado")
    command("email", _email, [output, repository, workdir, notify, config, apply],
            section="Correo", failure="No se envió el correo",
            help="envía el correo del día, si aún no se envió")
    command("state", _state, [repository, workdir, notify, apply],
            section="Estado de los avisos",
            failure="No se guardó el estado: el próximo correo puede repetir novedades",
            help="guarda en la rama de reportes lo que informó el último correo")
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
