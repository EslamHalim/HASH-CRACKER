import builtins
from concurrent.futures import ThreadPoolExecutor
import copy
import csv
from dataclasses import fields
from datetime import datetime, timedelta
from pathlib import Path
import re
from uuid import uuid4

import pytest

from core.models import AttackResult
from database import Database
from reports import generate_report
from reports import report_generator
from reports.report_generator import REPORT_FIELDS


def record(**changes):
    values = dict(
        session_id=str(uuid4()), created_at="2026-11-20T12:00:00.000000+00:00",
        target_hash="a" * 128, algorithm="sha512", attack_type="dictionary",
        wordlist="authorized.txt", candidates_tested=100, duration_seconds=2.0,
        candidates_per_second=50.0, status="found",
        recovered_candidate="PRIVATE-CANDIDATE-NEVER-EXPORT-927", total_candidates=200,
    )
    values.update(changes)
    return values


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.reader(stream))
    header_index = next(i for i, row in enumerate(rows) if row and row[0] == "session_id")
    header = rows[header_index]
    data = [dict(zip(header, row)) for row in rows[header_index + 1:] if len(row) == len(header)]
    return rows, header, data


@pytest.fixture
def pdf_observer(monkeypatch):
    # Observe the real renderer, not a substitute PDF implementation.
    import reportlab.platypus
    from reportlab.pdfgen.canvas import Canvas

    paragraphs, footers = [], []
    original_paragraph = reportlab.platypus.Paragraph
    original_draw_right = Canvas.drawRightString

    def paragraph(text, style=None, *args, **kwargs):
        rendered = original_paragraph(text, style, *args, **kwargs)
        paragraphs.append(rendered)
        return rendered

    def draw_right(canvas, x, y, text, *args, **kwargs):
        footers.append((canvas.getPageNumber(), x, y, text))
        return original_draw_right(canvas, x, y, text, *args, **kwargs)

    monkeypatch.setattr(reportlab.platypus, "Paragraph", paragraph)
    monkeypatch.setattr(Canvas, "drawRightString", draw_right)
    return paragraphs, footers


def test_report_fields_match_model_except_private_candidate():
    expected = [field.name for field in fields(AttackResult) if field.name != "recovered_candidate"]
    assert list(REPORT_FIELDS) == expected


def test_csv_contains_schema_metadata_interpretation_and_no_candidates(tmp_path):
    audit = record()
    original = copy.deepcopy(audit)
    path = generate_report([audit], tmp_path / "report.csv", "csv")
    rows, header, data = read_csv(path)
    assert path == tmp_path / "report.csv"
    assert all(field in header for field in REPORT_FIELDS)
    assert "recovered_candidate" not in header
    assert len(data) == 1
    assert data[0]["target_hash"] == "a" * 128
    assert data[0]["algorithm"] == "sha512"
    assert data[0]["possible_formats"] == "sha512"
    assert "not proof" in data[0]["format_reason"]
    metadata = {row[0]: row[1] for row in rows[:6] if len(row) == 2}
    assert "Offline Password Hash Audit Report" == metadata["report_title"]
    assert datetime.fromisoformat(metadata["generated_at_utc"]).utcoffset() == timedelta(0)
    assert metadata["record_count"] == "1"
    text = path.read_text(encoding="utf-8")
    assert "operator-selected, not proven" in text
    assert "offline supplied data only" in text
    assert "Argon2id" in text and "scrypt" in text
    assert "Reset authorized weak secrets" in text
    assert "Do not infer safety from not_found" in text
    assert audit["recovered_candidate"] not in text
    assert "recovered_candidate" not in text
    assert audit == original


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r", "\n", "   ="])
@pytest.mark.parametrize("field", REPORT_FIELDS)
def test_csv_formula_escaping_for_every_string_field(tmp_path, prefix, field):
    payload = prefix + 'SUM(1,2)";quoted'
    path = generate_report([record(**{field: payload})], tmp_path / "report.csv", "csv")
    _, _, data = read_csv(path)
    assert data[0][field] == "'" + payload


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
def test_csv_metadata_string_cells_are_also_formula_safe(tmp_path, monkeypatch, prefix):
    payload = prefix + "1+1"
    monkeypatch.setattr(report_generator, "_TITLE", payload)
    monkeypatch.setattr(report_generator, "_SCOPE", payload)
    monkeypatch.setattr(report_generator, "_ALGORITHM_NOTE", payload)
    monkeypatch.setattr(report_generator, "_PRIVACY_NOTE", payload)
    monkeypatch.setattr(report_generator, "_RECOMMENDATIONS", (payload,))
    rows, _, _ = read_csv(generate_report([], tmp_path / "report.csv", "csv"))
    for key in ["report_title", "scope_disclaimer", "algorithm_note", "privacy_note", "recommendation"]:
        assert next(row[1] for row in rows if row and row[0] == key) == "'" + payload


def test_csv_quotes_commas_newlines_and_unicode_round_trip(tmp_path):
    value = 'words,"quoted"\nsecond line \u20ac\u4e2d.txt'
    path = generate_report([record(wordlist=value, total_candidates=None)], tmp_path / "report.csv", "CSV")
    _, _, data = read_csv(path)
    assert data[0]["wordlist"] == value
    assert data[0]["total_candidates"] == ""


@pytest.mark.parametrize("target,expected", [
    ("A" * 32, "md5, ntlm"), ("a" * 40, "sha1"),
    ("a" * 64, "sha256"), ("a" * 128, "sha512"),
    ("g" * 32, "undetermined"), ("a" * 31, "undetermined"),
    ("", "undetermined"), (None, "undetermined"), (123, "undetermined"),
])
def test_format_identification_is_only_a_heuristic(tmp_path, target, expected):
    path = generate_report([record(target_hash=target, algorithm="ntlm")], tmp_path / "report.csv", "csv")
    _, _, data = read_csv(path)
    assert data[0]["possible_formats"] == expected
    assert data[0]["algorithm"] == "ntlm"  # Never replace the operator's selection.
    assert "not proven" in path.read_text(encoding="utf-8")


def test_empty_csv_has_metadata_schema_and_no_sample_audit(tmp_path):
    path = generate_report([], tmp_path / "empty.csv", "csv")
    rows, header, data = read_csv(path)
    assert data == []
    assert set(REPORT_FIELDS).issubset(header)
    assert ["record_count", "0"] in rows
    assert ["report_note", "No audit records supplied. No results are claimed."] in rows
    assert not any("sample" in str(row).lower() for row in rows)


def test_real_pdf_header_content_hash_wrapping_and_xml_escaping(tmp_path, pdf_observer):
    paragraphs, footers = pdf_observer
    malicious = '<img src="https://invalid.invalid/image"/><b>NOT MARKUP</b> & "quote"'
    audit = record(session_id=malicious, wordlist="<words & 'friends'>.txt")
    path = generate_report([audit], tmp_path / "audit.pdf", "pdf")
    content = path.read_bytes()
    assert content.startswith(b"%PDF-")
    assert content.rstrip().endswith(b"%%EOF")
    texts = "\n".join(p.text or "" for p in paragraphs)
    assert "&lt;img src=&quot;https://invalid.invalid/image&quot;/&gt;" in texts
    assert "&lt;b&gt;NOT MARKUP&lt;/b&gt; &amp; &quot;quote&quot;" in texts
    assert "&lt;words &amp; &#39;friends&#39;&gt;.txt" in texts
    assert audit["recovered_candidate"] not in texts
    assert "recovered_candidate" not in texts
    assert all(field in texts for field in REPORT_FIELDS)
    assert "operator-selected; not proven" in texts
    assert "syntax and length only, not proof" in texts
    hash_paragraph = next(p for p in paragraphs if p.text == "a" * 128)
    assert hash_paragraph.height > hash_paragraph.style.leading
    assert footers
    assert [footer[3] for footer in footers] == [f"Page {i}" for i in range(1, len(footers) + 1)]
    assert all(footer[2] < 48 for footer in footers)


def test_pdf_is_multi_page_with_page_numbers(tmp_path, pdf_observer):
    paragraphs, footers = pdf_observer
    path = generate_report([record() for _ in range(12)], tmp_path / "multi.pdf", "pdf")
    content = path.read_bytes()
    page_count = len(re.findall(rb"/Type\s*/Page\b", content))
    assert page_count > 1
    assert len(footers) == page_count
    assert [row[3] for row in footers] == [f"Page {i}" for i in range(1, page_count + 1)]
    assert sum((p.text or "").startswith("Audit record ") for p in paragraphs) == 12


def test_pdf_very_long_cell_splits_without_layout_failure(tmp_path, pdf_observer):
    paragraphs, footers = pdf_observer
    path = generate_report(
        [record(session_id="untrusted value " * 2000)], tmp_path / "long.pdf", "pdf",
    )
    assert path.read_bytes().startswith(b"%PDF-")
    assert len(footers) > 1


def test_empty_pdf_is_meaningful_and_real(tmp_path, pdf_observer):
    paragraphs, footers = pdf_observer
    path = generate_report([], tmp_path / "empty.pdf", "PDF")
    assert path.read_bytes().startswith(b"%PDF-")
    texts = "\n".join(p.text or "" for p in paragraphs)
    assert "No audit records supplied. No results are claimed." in texts
    assert "Audit record 1" not in texts
    assert footers[0][3] == "Page 1"


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
def test_private_and_unknown_fields_are_never_stringified(tmp_path, report_format):
    class PrivateValue:
        def __str__(self):
            raise AssertionError("Private values must not be inspected")

    audit = record(recovered_candidate=PrivateValue(), unrelated_operator_details=PrivateValue())
    path = generate_report([audit], tmp_path / f"private.{report_format}", report_format)
    assert path.is_file()


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
def test_reports_strip_wordlist_directories_even_for_direct_input(tmp_path, report_format, pdf_observer):
    paragraphs, _ = pdf_observer
    audit = record(wordlist="C:\\SENSITIVE-OPERATOR-PATH\\words.txt")
    path = generate_report([audit], tmp_path / f"audit.{report_format}", report_format)
    text = path.read_text(encoding="utf-8") if report_format == "csv" else "\n".join(p.text or "" for p in paragraphs)
    assert "words.txt" in text
    assert "SENSITIVE-OPERATOR-PATH" not in text
    assert audit["wordlist"].startswith("C:\\")


def test_csv_does_not_import_reportlab_and_missing_pdf_dependency_is_explicit(tmp_path, monkeypatch):
    original_import = builtins.__import__

    def without_reportlab(name, *args, **kwargs):
        if name.startswith("reportlab"):
            raise ImportError("simulated missing dependency")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_reportlab)
    assert generate_report([], tmp_path / "available.csv", "csv").is_file()
    destination = tmp_path / "unavailable.pdf"
    destination.write_bytes(b"existing export")
    with pytest.raises(RuntimeError, match="require ReportLab"):
        generate_report([], destination, "pdf")
    assert destination.read_bytes() == b"existing export"
    assert list(tmp_path.glob(".audit-report-*.tmp")) == []


@pytest.mark.parametrize("report_format", ["html", "txt", "", None, 1, "pdf;command"])
def test_invalid_format_does_not_create_output(tmp_path, report_format):
    destination = tmp_path / "not-created" / "report"
    with pytest.raises(ValueError):
        generate_report([], destination, report_format)
    assert not destination.parent.exists()


@pytest.mark.parametrize("records", [None, {}, (), [None], [1], ["record"]])
def test_invalid_record_container_is_rejected(tmp_path, records):
    with pytest.raises(TypeError):
        generate_report(records, tmp_path / "bad.csv", "csv")
    assert not (tmp_path / "bad.csv").exists()


@pytest.mark.parametrize("field", ["status", "duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds"])
@pytest.mark.parametrize("value", [{"nested": 1}, [], float("nan"), float("inf")])
def test_invalid_scalar_report_data_is_rejected(tmp_path, field, value):
    with pytest.raises(ValueError):
        generate_report([record(**{field: value})], tmp_path / "bad.csv", "csv")
    assert not (tmp_path / "bad.csv").exists()


def test_missing_fields_are_not_fabricated(tmp_path):
    path = generate_report([{}], tmp_path / "missing.csv", "csv")
    _, _, data = read_csv(path)
    assert all(data[0][field] == "" for field in REPORT_FIELDS)
    assert data[0]["possible_formats"] == "undetermined"


@pytest.mark.parametrize("output_path,error", [(None, TypeError), (123, TypeError), ("", ValueError), ("bad\x00path", ValueError)])
def test_invalid_output_paths(output_path, error):
    with pytest.raises(error):
        generate_report([], output_path, "csv")


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
def test_include_candidates_is_explicit_opt_in(tmp_path, pdf_observer, report_format):
    paragraphs, _ = pdf_observer
    audit = record(recovered_candidate="ExplicitOptInCandidate_42")
    default_path = generate_report([audit], tmp_path / f"default.{report_format}", report_format)
    default_text = (default_path.read_text(encoding="utf-8") if report_format == "csv"
                    else "\n".join(p.text or "" for p in paragraphs))
    assert "ExplicitOptInCandidate_42" not in default_text
    if report_format == "csv":
        assert "always omitted" in default_text
    paragraphs.clear()
    opted_in_path = generate_report([audit], tmp_path / f"opted-in.{report_format}", report_format,
                                    include_candidates=True)
    opted_in_text = (opted_in_path.read_text(encoding="utf-8") if report_format == "csv"
                     else "\n".join(p.text or "" for p in paragraphs))
    assert "ExplicitOptInCandidate_42" in opted_in_text
    if report_format == "csv":
        assert "explicit request" in opted_in_text


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
def test_include_candidates_still_never_stringifies_a_non_string_value(tmp_path, report_format):
    class PrivateValue:
        def __str__(self):
            raise AssertionError("Private values must not be inspected")

    audit = record(recovered_candidate=PrivateValue())
    with pytest.raises(ValueError):
        generate_report([audit], tmp_path / f"rejected.{report_format}", report_format, include_candidates=True)


@pytest.mark.parametrize("value", [1, [], {}, True])
def test_include_candidates_rejects_non_string_scalar(tmp_path, value):
    with pytest.raises(ValueError):
        generate_report([record(recovered_candidate=value)], tmp_path / "bad.csv", "csv", include_candidates=True)


@pytest.mark.parametrize("value", [1, "yes", None, 0])
def test_include_candidates_requires_boolean(tmp_path, value):
    with pytest.raises(TypeError):
        generate_report([], tmp_path / "bad.csv", "csv", include_candidates=value)


def test_report_failure_keeps_existing_destination_and_cleans_temporary_file(tmp_path, monkeypatch):
    destination = tmp_path / "report.csv"
    destination.write_text("previous complete export", encoding="utf-8")

    def interrupted_writer(records, path, generated_at, include_candidates=False):
        path.write_text("partial output", encoding="utf-8")
        raise OSError("simulated write failure")

    monkeypatch.setattr(report_generator, "_write_csv", interrupted_writer)
    with pytest.raises(OSError, match="simulated write failure"):
        generate_report([record()], destination, "csv")
    assert destination.read_text(encoding="utf-8") == "previous complete export"
    assert list(tmp_path.glob(".audit-report-*.tmp")) == []


def test_parent_creation_string_path_and_atomic_replacement(tmp_path):
    destination = tmp_path / "nested" / "report.csv"
    returned = generate_report([record()], str(destination), "csv")
    assert isinstance(returned, Path)
    assert returned == destination
    generate_report([], destination, "csv")
    assert read_csv(destination)[2] == []
    assert list(destination.parent.glob(".audit-report-*.tmp")) == []


def test_parallel_reports_use_independent_temporary_files(tmp_path):
    destination = tmp_path / "shared.csv"

    def export(index):
        return generate_report(
            [record(wordlist=f"run-{index}.txt") for _ in range(3)], destination, "csv",
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        assert all(path == destination for path in executor.map(export, range(16)))
    data = read_csv(destination)[2]
    assert len(data) == 3
    assert len({row["wordlist"] for row in data}) == 1
    assert list(tmp_path.glob(".audit-report-*.tmp")) == []


def test_persisted_candidate_is_excluded_from_both_report_formats(tmp_path, pdf_observer, capsys):
    paragraphs, _ = pdf_observer
    database = Database(tmp_path / "audits.sqlite3")
    audit = AttackResult(**record())
    database.save(audit, store_candidate=True)
    stored = database.history()
    assert stored[0]["recovered_candidate"] == audit.recovered_candidate
    csv_path = generate_report(stored, tmp_path / "stored.csv", "csv")
    generate_report(stored, tmp_path / "stored.pdf", "pdf")
    assert audit.recovered_candidate not in csv_path.read_text(encoding="utf-8")
    assert audit.recovered_candidate not in "\n".join(p.text or "" for p in paragraphs)
    assert stored[0]["recovered_candidate"] == audit.recovered_candidate
    assert capsys.readouterr() == ("", "")


def test_pdf_xml_control_characters_are_sanitized(tmp_path, pdf_observer):
    paragraphs, _ = pdf_observer
    path = generate_report(
        [record(session_id="line\x00\x01\ufffe\r\nnext\tvalue")], tmp_path / "controls.pdf", "pdf",
    )
    assert path.read_bytes().startswith(b"%PDF-")
    texts = "\n".join(p.text or "" for p in paragraphs)
    assert "\x00" not in texts and "\x01" not in texts and "\ufffe" not in texts
    # ReportLab normalizes consecutive spaces while preserving the line break.
    assert "<br/>next value" in texts


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
@pytest.mark.parametrize("metrics", [
    (0, None, None, None),
    (0, 0, 0.0, 0.0),
    (7, 83, 17.25, 2.125),
    (12, 0, 100.0, 0.0),
])
def test_persisted_progress_metrics_export_without_candidates(tmp_path, pdf_observer, report_format, metrics):
    metric_fields = ("duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds")
    assert REPORT_FIELDS[-5:-1] == metric_fields
    assert REPORT_FIELDS[-1] == "wordlist_size_bytes"
    database = Database(tmp_path / "metrics.sqlite3")
    audit = AttackResult(**record(**dict(zip(metric_fields, metrics))))
    database.save(audit, store_candidate=True)
    stored = database.history()
    original = copy.deepcopy(stored)
    path = generate_report(stored, tmp_path / f"metrics.{report_format}", report_format)
    if report_format == "csv":
        _, header, rows = read_csv(path)
        assert header == list(REPORT_FIELDS) + ["possible_formats", "format_reason"]
        for field in metric_fields:
            value = stored[0][field]
            assert rows[0][field] == ("" if value is None else str(value))
        text = path.read_text(encoding="utf-8")
    else:
        paragraphs, _ = pdf_observer
        texts = [paragraph.text for paragraph in paragraphs]
        for field in metric_fields:
            value = stored[0][field]
            assert texts[texts.index(field) + 1] == ("Not recorded" if value is None else str(value))
        text = "\n".join(texts)
        assert path.read_bytes().startswith(b"%PDF-")
    assert audit.recovered_candidate not in text
    assert "recovered_candidate" not in text
    assert stored == original


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
def test_wordlist_size_export_is_actual_metadata(tmp_path, pdf_observer, report_format):
    path = generate_report([record(wordlist_size_bytes=45)], tmp_path / f"source.{report_format}", report_format)
    if report_format == "csv":
        assert read_csv(path)[2][0]["wordlist_size_bytes"] == "45"
    else:
        texts = [paragraph.text for paragraph in pdf_observer[0]]
        assert texts[texts.index("wordlist_size_bytes") + 1] == "45"


@pytest.mark.parametrize("report_format", ["csv", "pdf"])
def test_legacy_reports_leave_unrecorded_progress_unknown(tmp_path, pdf_observer, report_format):
    # A terminal status and a known total are not grounds for inventing metrics.
    legacy = record(status="not_found", candidates_tested=200, total_candidates=200)
    path = generate_report([legacy], tmp_path / f"legacy.{report_format}", report_format)
    for field in REPORT_FIELDS[-5:]:
        if report_format == "csv":
            assert read_csv(path)[2][0][field] == ""
        else:
            texts = [paragraph.text for paragraph in pdf_observer[0]]
            assert texts[texts.index(field) + 1] == "Not recorded"
        assert field not in legacy


@pytest.mark.parametrize("field", REPORT_FIELDS[-5:])
def test_pdf_progress_fields_escape_untrusted_markup(tmp_path, pdf_observer, field):
    payload = '<b>untrusted metric</b> & "quote"'
    path = generate_report([record(**{field: payload})], tmp_path / "metrics.pdf", "pdf")
    assert path.read_bytes().startswith(b"%PDF-")
    texts = [paragraph.text for paragraph in pdf_observer[0]]
    assert texts[texts.index(field) + 1] == '&lt;b&gt;untrusted metric&lt;/b&gt; &amp; &quot;quote&quot;'
