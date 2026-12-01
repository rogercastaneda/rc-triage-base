from collections.abc import Collection, Mapping

_SCANNER_PREFIX = "TRIVY_"
# Says where the database is stored, not what gets reported.
_ALLOWED = frozenset({"TRIVY_CACHE_DIR"})


def scanner_environment(environ: Mapping[str, str], hidden: Collection[str]) -> dict[str, str]:
    """Every Trivy flag can be set through a TRIVY_ variable, and a filtered finding would be
    reported as resolved. The hidden variables are credentials that Trivy does not need.
    """
    return {
        name: value
        for name, value in environ.items()
        if name not in hidden
        and (name in _ALLOWED or not name.upper().startswith(_SCANNER_PREFIX))
    }
