import base64
import hashlib
import re
from html.parser import HTMLParser

import pytest
from builders import NOW, finding, old, previous, result

from rc_triage.core.compare import compare
from rc_triage.core.escaping import escape_markdown, markdown_link, web_url
from rc_triage.core.html_assets import SCRIPT, STYLE
from rc_triage.core.report import build_report
from rc_triage.core.report_html import to_html
from rc_triage.core.report_markdown import to_markdown
from rc_triage.models import Notice, ScannerInfo, ScanStatus, Severity

PAYLOAD = '"\'></td></script><script>alert(1)</script><img src=x onerror=alert(2)>'
MARKDOWN_PAYLOAD = "a|b\n## injected [x](javascript:alert(3)) `c` \\| <b>"
HOSTILE = PAYLOAD + MARKDOWN_PAYLOAD
TAGS = {
    "html", "head", "meta", "title", "style", "body", "main", "script", "h1", "h2", "h3", "p",
    "section", "strong", "div", "table", "thead", "tbody", "tr", "th", "td", "span", "a",
    "label", "select", "option", "input",
}


def hostile_report(url="https://example.invalid/a"):
    def hostile(**overrides):
        return old(**{
            "repo": f"acme/{HOSTILE}", "branch": HOSTILE,
            "lockfile": f"{HOSTILE}/package-lock.json", "package": HOSTILE,
            "installed_version": HOSTILE, "fixed_version": HOSTILE,
            "vulnerability_id": HOSTILE, "title": HOSTILE, "url": url,
        } | overrides)

    current = hostile()
    results = [
        result(current.repo, findings=[current], branch=HOSTILE, uncovered_manifests=(HOSTILE,)),
        result(f"acme/broken-{HOSTILE}", status=ScanStatus.FAILED, error=HOSTILE),
        result(f"acme/partial-{HOSTILE}", status=ScanStatus.PARTIAL, branch=HOSTILE,
               uncovered_manifests=(HOSTILE,)),
    ]
    before = previous(
        hostile(vulnerability_id=f"solved-{HOSTILE}"),
        hostile(repo=f"gone/{HOSTILE}"),
    )
    return build_report(
        compare(results, before),
        [Notice(HOSTILE, HOSTILE)],
        scanner=ScannerInfo(HOSTILE, HOSTILE),
        generated_at=NOW,
        severity_min=Severity.LOW,
    )


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.elements: list[tuple[str, dict]] = []
        self.scripts: list[str] = []
        self._in_script = False
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))
        self._in_script = tag == "script"

    def handle_endtag(self, tag):
        self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)


def test_third_party_text_creates_no_element_attribute_or_script():
    page = Page(to_html(hostile_report()))

    assert {tag for tag, _ in page.elements} <= TAGS
    assert page.scripts == [SCRIPT]
    attributes = {name for _, attrs in page.elements for name in attrs}
    assert not any(name.startswith("on") or name in {"src", "action"} for name in attributes)


def test_third_party_text_reaches_attributes_intact_and_contained():
    page = Page(to_html(hostile_report()))
    repositories = {a["data-repo"] for _, a in page.elements if "data-repo" in a}
    options = {a.get("value") for tag, a in page.elements if tag == "option"}

    assert repositories
    assert repositories <= options
    assert any("<script>alert(1)</script>" in value for value in repositories)


def test_html_loads_nothing_external_and_only_allows_its_own_script():
    text = to_html(hostile_report())
    page = Page(text)
    policy = next(
        a["content"] for t, a in page.elements
        if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"
    )
    digest = base64.b64encode(hashlib.sha256(page.scripts[0].encode()).digest()).decode()

    assert "default-src 'none'" in policy
    assert f"script-src 'sha256-{digest}'" in policy
    assert not [t for t, _ in page.elements if t in {"link", "img", "iframe", "object"}]
    assert "url(" not in STYLE and "@import" not in STYLE
    assert "innerHTML" not in SCRIPT


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        " javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "java\tscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:x",
        "file:///etc/passwd",
        "//example.invalid/x",
        "/relative",
        "ftp://example.invalid",
        "https:example.invalid",
        "https://",
        "https:///path",
        " https://example.invalid",
        "https://example.invalid/a b",
        "https://example.invalid/\nx",
        "",
    ],
)
def test_only_http_and_https_addresses_become_links(url):
    report = make_single(url)

    assert web_url(url) is None
    assert not [a for tag, a in Page(to_html(report)).elements if tag == "a"]
    assert "](" not in to_markdown(report)
    assert markdown_link("CVE-1", url) == "CVE-1"


@pytest.mark.parametrize("url", ["http://example.invalid", "HTTPS://example.invalid/a?b=1&c=2#d"])
def test_web_addresses_are_linked_in_both_reports(url):
    report = make_single(url)

    links = [a["href"] for tag, a in Page(to_html(report)).elements if tag == "a"]
    assert links == [url]
    assert f"[CVE-0000-0001]({url})" in to_markdown(report)


def make_single(url):
    return build_report(
        compare([result(findings=[finding(url=url)])], None),
        [],
        scanner=ScannerInfo("1", "2"),
        generated_at=NOW,
        severity_min=Severity.LOW,
    )


def test_link_address_cannot_close_the_link_or_the_cell():
    link = markdown_link("x", 'https://example.invalid/a)[y](javascript:z)|<b>"`\\')

    assert link == (
        "[x](https://example.invalid/a%29[y]%28javascript:z%29%7C%3Cb%3E%22%60%5C)"
    )


def test_markdown_text_cannot_open_cells_links_html_or_lines():
    escaped = escape_markdown(MARKDOWN_PAYLOAD)

    assert escaped == (
        "a\\|b ## injected \\[x\\](javascript:alert(3)) \\`c\\` \\\\\\| &lt;b&gt;"
    )


def test_markdown_tables_keep_their_shape_with_hostile_text():
    markdown = to_markdown(hostile_report())
    lines = markdown.splitlines()
    unescaped_pipe = re.compile(r"(?<!\\)(?:\\\\)*\|")
    widths = []
    for line in [*lines, ""]:
        if line.startswith("|"):
            widths.append(len(unescaped_pipe.findall(line)))
        elif widths:
            assert len(set(widths)) == 1
            widths = []

    assert "<" not in markdown and "<script" not in markdown
    assert not [line for line in lines if line.startswith("## injected")]


def test_invisible_direction_overrides_are_removed():
    hidden = "safe‮gpj.exe​\x1b[31m"

    assert escape_markdown(hidden) == "safe gpj.exe  \\[31m"
