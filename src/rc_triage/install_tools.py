"""Installs the pinned uv and Trivy in the workflow.

It runs with the runner's Python before there are dependencies: standard library only.
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from rc_triage.adapters.actions import add_to_path
from rc_triage.adapters.releases import install
from rc_triage.core.releases import TRIVY, UV
from rc_triage.models import StepError


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m rc_triage.install_tools",
        description="Descarga uv y Trivy para Linux x86_64 y comprueba su suma sha256.",
    )
    parser.add_argument("directory", help="carpeta donde se dejan los ejecutables")
    directory = Path(parser.parse_args(argv).directory).resolve()
    try:
        for release in (UV, TRIVY):
            path = install(release, directory)
            print(f"{release.name} {release.version} verificado e instalado en {path}")
    except StepError as error:
        print(error, file=sys.stderr)
        return 1
    add_to_path(directory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
