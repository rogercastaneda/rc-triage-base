import argparse
import sys
import traceback
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from rc_triage.adapters.config_file import load_config, load_notification_config
from rc_triage.adapters.github import resolve_token
from rc_triage.adapters.notification_files import load_state
from rc_triage.adapters.previous_file import load_previous
from rc_triage.adapters.snapshot_file import load_snapshot
from rc_triage.adapters.store import write_json
from rc_triage.core.compare import compare
from rc_triage.core.config import ConfigError
from rc_triage.core.day import day_in, parse_day
from rc_triage.core.links import CentralLinks
from rc_triage.core.notification_state import StateError
from rc_triage.core.previous import DatasetError
from rc_triage.core.render import to_text
from rc_triage.core.serialize import to_document
from rc_triage.core.summary import comparison_text, summary_text
from rc_triage.models import RepoRef, ScanResult, ScanStatus, StepError
from rc_triage.outputs import DATASET, write_outputs
from rc_triage.preview import describe, write_preview
from rc_triage.run import hidden_variables, run_all
from rc_triage.scan import failed_result, prepare_scanner, scan_repository

_EXIT_REPOSITORY_FAILED = 1
_EXIT_NOT_RUN = 2
_EXIT_UNEXPECTED = 3
_DEFAULT_CONFIG = "config.yaml"  # Local and ignored by git.
_EXAMPLE_CONFIG = "config.example.yaml"
# Only used to build the links of a preview.
_EXAMPLE_CENTRAL = "dueno/repositorio-central"


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    arguments = parser.parse_args(argv)
    return arguments.handler(parser, arguments)


def _run(parser: argparse.ArgumentParser, arguments: argparse.Namespace) -> int:
    if not arguments.unattended:
        return _run_configured(parser, arguments)
    try:
        return _run_configured(parser, arguments)
    except Exception:
        # Python would exit with 1, which tells the workflow that the results can be published.
        traceback.print_exc()
        return _EXIT_UNEXPECTED


def _run_configured(parser: argparse.ArgumentParser, arguments: argparse.Namespace) -> int:
    _require_file(parser, Path(arguments.config))
    try:
        config = load_config(Path(arguments.config))
    except ConfigError as error:
        parser.error(str(error))
    output = Path(arguments.output_dir)
    try:
        # Read before the slow scan, and before anything overwrites it.
        previous = load_previous(output / DATASET)
    except DatasetError as error:
        print(
            f"No se puede comparar con la ejecución anterior: {error}\n"
            "No se escaneó ni se modificó nada. Revisa el archivo, muévelo a otro sitio (la "
            "siguiente ejecución será una línea base) o usa otra carpeta con --output-dir.",
            file=sys.stderr,
        )
        return _EXIT_NOT_RUN
    generated_at = datetime.now(UTC)
    try:
        outcome = run_all(
            config,
            scanned_at=generated_at,
            on_result=_progress,
            unattended=arguments.unattended,
        )
    except StepError as error:
        print(f"No se pudo iniciar el escaneo: {error}", file=sys.stderr)
        return _EXIT_NOT_RUN
    comparison = compare(outcome.results, previous)
    paths = write_outputs(
        comparison,
        outcome.notices,
        scanner=outcome.scanner,
        generated_at=generated_at,
        severity_min=config.severity_min,
        directory=output,
    )
    print(summary_text(comparison.results, outcome.notices))
    print(f"\n{comparison_text(comparison)}")
    print("\nResultados:", *(f"  {path}" for path in paths), sep="\n")
    failed = any(r.status is ScanStatus.FAILED for r in comparison.results)
    return _EXIT_REPOSITORY_FAILED if failed else 0


def _scan(parser: argparse.ArgumentParser, arguments: argparse.Namespace) -> int:
    try:
        repo = RepoRef.parse(arguments.repo)
    except ValueError as error:
        parser.error(str(error))
    scanned_at = datetime.now(UTC)
    hidden_env = hidden_variables([arguments.token_env])
    try:
        scanner = prepare_scanner(hidden_env)
    except StepError as error:
        result = failed_result(str(repo), str(error), scanned_at)
    else:
        result = scan_repository(
            repo,
            branch=arguments.branch,
            token=resolve_token(arguments.token_env),
            hidden_env=hidden_env,
            scanner=scanner,
            scanned_at=scanned_at,
        )
    output = Path(arguments.output_dir) / f"{repo.owner}__{repo.name}.json"
    write_json(to_document(result), output)
    print(f"{to_text(result)}\n\nResultado guardado en {output}")
    return _EXIT_REPOSITORY_FAILED if result.status is ScanStatus.FAILED else 0


def _notify(parser: argparse.ArgumentParser, arguments: argparse.Namespace) -> int:
    """A preview and nothing else: sending belongs to the workflow."""
    _require_file(parser, Path(arguments.config))
    try:
        settings = load_notification_config(Path(arguments.config))
        central = RepoRef.parse(arguments.repository)
    except ValueError as error:  # ConfigError included.
        parser.error(str(error))
    output = Path(arguments.output_dir)
    preview_dir = Path(arguments.preview_dir) if arguments.preview_dir else output / "preview"
    try:
        state = None
        if arguments.state:
            state = load_state(Path(arguments.state))
            if state is None:
                raise StateError(f"no existe {arguments.state}")
        preview = write_preview(
            load_snapshot(output / DATASET),
            settings,
            state,
            day=arguments.date or day_in(datetime.now(UTC), settings.timezone),
            links=CentralLinks(str(central)),
            directory=preview_dir,
        )
    except (DatasetError, StateError, StepError) as error:
        print(f"No se pudo generar la vista previa: {error}", file=sys.stderr)
        return _EXIT_NOT_RUN
    print(describe(preview))
    return 0


def _require_file(parser: argparse.ArgumentParser, config: Path) -> None:
    if not config.exists():
        parser.error(
            f"no existe {config}. Créalo desde la carpeta del proyecto con "
            f"`cp {_EXAMPLE_CONFIG} {config}` y cambia sus valores ficticios por los tuyos"
        )


def _day(value: str) -> date:
    try:
        return parse_day(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "se espera una fecha válida con el formato AAAA-MM-DD"
        ) from None


def _progress(done: int, total: int, result: ScanResult) -> None:
    print(f"[{done}/{total}] {result.repo}: {result.status.value}", file=sys.stderr, flush=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rc-triage", description="Busca dependencias vulnerables en repositorios de GitHub."
    )
    commands = parser.add_subparsers(required=True, metavar="{run,scan,notify}")
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--output-dir", default="out", help="carpeta de resultados (por defecto: out)"
    )

    run = commands.add_parser(
        "run", parents=[shared], help="escanea todos los repositorios configurados"
    )
    run.add_argument("--config", default=_DEFAULT_CONFIG, help=f"por defecto: {_DEFAULT_CONFIG}")
    run.add_argument(
        "--unattended",
        action="store_true",
        help="modo desatendido: los tokens salen solo de sus variables, sin usar la sesión de gh",
    )
    run.set_defaults(handler=_run)

    scan = commands.add_parser("scan", parents=[shared], help="escanea un repositorio")
    scan.add_argument("repo", help="dueño/nombre")
    scan.add_argument("--branch", help="rama a escanear (por defecto, la rama por defecto)")
    scan.add_argument(
        "--token-env",
        default="GITHUB_TOKEN",
        help="variable de entorno con el token; si está vacía se usa la sesión de gh",
    )
    scan.set_defaults(handler=_scan)

    notify = commands.add_parser(
        "notify",
        parents=[shared],
        help="escribe en archivos las issues y el correo, sin enviar nada",
    )
    notify.add_argument(
        "--config", default=_DEFAULT_CONFIG, help=f"por defecto: {_DEFAULT_CONFIG}"
    )
    notify.add_argument(
        "--preview-dir",
        help="carpeta vacía donde escribir (por defecto: preview, dentro de la de resultados)",
    )
    notify.add_argument(
        "--state",
        help="notifications.json con lo que informó el último correo (sin él, es el primer correo)",
    )
    notify.add_argument(
        "--date",
        type=_day,
        help="día del correo, AAAA-MM-DD (por defecto: hoy en notifications.timezone)",
    )
    notify.add_argument(
        "--repository",
        default=_EXAMPLE_CENTRAL,
        help="repositorio central para los enlaces a los reportes, dueño/nombre",
    )
    notify.set_defaults(handler=_notify)
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
