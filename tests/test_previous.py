import json
from pathlib import Path

import pytest
from builders import NOW

from rc_triage.adapters.previous_file import load_previous
from rc_triage.core.compare import compare
from rc_triage.core.consolidate import consolidate
from rc_triage.core.parser import parse_report
from rc_triage.core.previous import DatasetError
from rc_triage.models import FindingState, ScannerInfo, ScanResult, ScanStatus

FIXTURES = Path(__file__).parent / "fixtures"


def phase_b_document():
    """findings.json as written before comparisons existed: no state, resolved or comparison."""
    return json.loads((FIXTURES / "dataset_phase_b.json").read_text(encoding="utf-8"))


def stored(tmp_path, content):
    path = tmp_path / "findings.json"
    path.write_text(content, encoding="utf-8")
    return path


def test_phase_b_dataset_is_a_valid_previous_dataset(tmp_path):
    previous = load_previous(stored(tmp_path, json.dumps(phase_b_document())))

    assert previous.repositories == ("acme/docs", "acme/web")
    assert [f.vulnerability_id for f in previous.findings] == ["CVE-0000-0001", "CVE-0000-0002"]
    assert previous.findings[0].vendor_ids == ("GHSA-0000-0000-0001",)
    assert previous.findings[0].severity.name == "CRITICAL"


def test_written_dataset_reads_back_as_the_same_findings(tmp_path):
    report = json.loads((FIXTURES / "trivy_report.json").read_text(encoding="utf-8"))
    targets, findings = parse_report(report, repo="acme/web", branch="main", scanned_at=NOW)
    scanned = ScanResult("acme/web", ScanStatus.OK, NOW, "main", targets=targets, findings=findings)
    document = consolidate(
        compare([scanned], None), [], scanner=ScannerInfo("1", "2"), generated_at=NOW
    )

    previous = load_previous(stored(tmp_path, json.dumps(document)))
    again = compare([scanned], previous)

    assert previous.generated_at == NOW
    assert sorted(previous.findings, key=repr) == sorted(findings, key=repr)
    assert {t.state for t in again.findings} == {FindingState.EXISTING}
    assert again.resolved == ()


def test_missing_dataset_means_there_is_no_previous_run(tmp_path):
    assert load_previous(tmp_path / "nowhere" / "findings.json") is None


def broken(change):
    document = phase_b_document()
    change(document)
    return json.dumps(document)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        json.dumps(phase_b_document())[:200],
        "[]",
        "{}",
        "null",
        "[" * 100_000,
        broken(lambda d: d.pop("findings")),
        broken(lambda d: d.pop("repositories")),
        broken(lambda d: d.update(findings={})),
        broken(lambda d: d.update(generated_at="yesterday")),
        broken(lambda d: d["repositories"].append({"status": "ok"})),
        broken(lambda d: d["findings"].append("x")),
        broken(lambda d: d["findings"][0].pop("lockfile")),
        broken(lambda d: d["findings"][0].update(package=None)),
        broken(lambda d: d["findings"][0].update(severity="SEVERE")),
        broken(lambda d: d["findings"][0].update(severity=["HIGH"])),
        broken(lambda d: d["findings"][0].update(dev="false")),
        broken(lambda d: d["findings"][0].update(vendor_ids="GHSA")),
        broken(lambda d: d["findings"][0].update(scanned_at=5)),
    ],
)
def test_unreadable_dataset_is_an_error_and_not_a_first_run(tmp_path, content):
    with pytest.raises(DatasetError):
        load_previous(stored(tmp_path, content))


def test_dataset_that_is_not_text_or_not_a_file_is_an_error(tmp_path):
    binary = tmp_path / "findings.json"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(DatasetError):
        load_previous(binary)

    directory = tmp_path / "other" / "findings.json"
    directory.mkdir(parents=True)
    with pytest.raises(DatasetError):
        load_previous(directory)


def test_dangling_link_is_an_error(tmp_path):
    link = tmp_path / "findings.json"
    link.symlink_to(tmp_path / "unmounted.json")

    with pytest.raises(DatasetError):
        load_previous(link)


def test_error_names_the_place_without_quoting_the_file(tmp_path):
    content = broken(lambda d: d["findings"][1].update(severity="private-value"))

    with pytest.raises(DatasetError) as error:
        load_previous(stored(tmp_path, content))

    assert "findings[1]" in str(error.value)
    assert "severity" in str(error.value)
    assert "private-value" not in str(error.value)
