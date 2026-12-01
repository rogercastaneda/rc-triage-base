"""Web addresses: the reports of the central repository and the issue of each affected one."""

from dataclasses import dataclass

BRANCH = "reports"
_WEB_ROOT = "https://github.com/"


@dataclass(frozen=True)
class CentralLinks:
    """Where the reports live. Nothing here points to a scanned repository."""

    repository: str  # owner/name

    @property
    def report(self) -> str:
        """GitHub renders this one; report.html would be shown as source."""
        return f"{_WEB_ROOT}{self.repository}/blob/{BRANCH}/README.md"

    @property
    def published(self) -> str:
        return f"{_WEB_ROOT}{self.repository}/tree/{BRANCH}"


def issue_url(repository: str, number: int) -> str:
    """`repository` is the affected one, owner/name: its issue lives there."""
    return f"{_WEB_ROOT}{repository}/issues/{number}"
