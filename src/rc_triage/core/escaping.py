"""Everything shown in a report may come from a third party."""

import html
import re
from urllib.parse import quote

_WEB_URL = re.compile(r"https?://[^/\\\s?#]\S*", re.IGNORECASE)
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]|~$])")
# Parentheses, angle brackets, pipes and quotes are encoded: they would break the link or the table.
_URL_SAFE = ":/?#[]@!$&'*+,;=%-._~"
_BACKTICKS = re.compile("`+")
_MAX_SPAN = 300


def single_line(value: str) -> str:
    """Control characters, line breaks and invisible direction overrides become spaces."""
    return "".join(character if character.isprintable() else " " for character in value)


def web_url(value: str) -> str | None:
    """Only a plain http or https address may become a link."""
    return value if value.isprintable() and _WEB_URL.fullmatch(value) else None


def escape_html(value: str) -> str:
    """Safe both as text and inside a quoted attribute."""
    return html.escape(single_line(value), quote=True)


def html_link(label: str, url: str) -> str:
    target = web_url(url)
    if target is None:
        return escape_html(label)
    return f'<a href="{escape_html(target)}" rel="noopener noreferrer">{escape_html(label)}</a>'


def escape_markdown(value: str) -> str:
    """For inline text, including table cells. Not for text that starts a block."""
    text = _MARKDOWN_SPECIAL.sub(r"\\\1", single_line(value))
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def code_span(value: str) -> str:
    """For issues: GitHub reads no mention, reference, address or markup inside a code span.

    Not for table cells, where a pipe would still split it.
    """
    text = single_line(value).strip() or "-"
    if len(text) > _MAX_SPAN:
        text = f"{text[:_MAX_SPAN]}…"
    # A fence longer than any run of backticks inside cannot be closed by the value.
    fence = "`" * (max(map(len, _BACKTICKS.findall(text)), default=0) + 1)
    padding = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{padding}{text}{padding}{fence}"


def markdown_link(label: str, url: str) -> str:
    target = web_url(url)
    if target is None:
        return escape_markdown(label)
    return f"[{escape_markdown(label)}]({quote(target, safe=_URL_SAFE)})"
