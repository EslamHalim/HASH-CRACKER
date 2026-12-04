"""Privacy-preserving CSV and real ReportLab PDF audit reports."""

import csv
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import re
import tempfile
from threading import Lock
from xml.sax.saxutils import escape


# Windows cannot always replace the same destination concurrently.
_REPLACE_LOCK = Lock()
REPORT_FIELDS = (
    "session_id", "created_at", "target_hash", "algorithm", "attack_type",
    "wordlist", "candidates_tested", "duration_seconds", "candidates_per_second",
    "status", "total_candidates",
    "duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds",
    "wordlist_size_bytes",
)
_FORMAT_FIELDS = ("possible_formats", "format_reason")
_TITLE = "Offline Password Hash Audit Report"
_SCOPE = (
    "Authorized offline supplied data only. This report describes only the supplied "
    "audit records; it does not assess live services, ownership, or authorization."
)
_ALGORITHM_NOTE = (
    "The algorithm is operator-selected, not proven. Possible format identification "
    "uses only hexadecimal syntax and length; matching a format does not prove the "
    "algorithm, provenance, or security of a hash."
)
_PRIVACY_NOTE = "Recovered candidates are always omitted from reports."
_PROGRESS_NOTE = (
    "Dictionary totals count raw input records, including duplicates. Tested counts only "
    "completed candidate hashes; skipped duplicates are separate. Remaining and completion "
    "account for tested plus skipped records, not global uniqueness. Rate is the whole-run "
    "average. Unknown metrics stay blank; incomplete terminal runs have no active ETA. "
    "Legacy records may lack totals and detailed accounting."
)
_RECOMMENDATIONS = (
    "Use modern salted Argon2id or scrypt with appropriately configured work factors.",
    "Reset authorized weak secrets and review reuse through approved procedures.",
    "Do not infer safety from not_found: only the supplied candidates and audit "
    "limits were tested. Cancelled and time_limit runs are incomplete.",
)


def _format_identification(target: object) -> tuple[str, str]:
    if not isinstance(target, str) or not re.fullmatch(r"[0-9a-fA-F]+", target):
        return "undetermined", "No supported hexadecimal format can be inferred."
    candidates = {32: "md5, ntlm", 40: "sha1", 64: "sha256", 128: "sha512"}
    if len(target) not in candidates:
        return "undetermined", "Length does not match a supported hexadecimal format."
    return (
        candidates[len(target)],
        f"{len(target)} hexadecimal characters; syntax and length only, not proof.",
    )


def _privacy_note(include_candidates: bool) -> str:
    if include_candidates:
        return ("Recovered candidates are included in this report by explicit request. "
                "Handle this file as sensitive and restrict its distribution accordingly.")
    return _PRIVACY_NOTE


def _prepare_records(records: list[dict], include_candidates: bool = False) -> list[dict]:
    if not isinstance(records, list):
        raise TypeError("records must be a list of dictionaries")
    prepared = []
    for record in records:
        if not isinstance(record, dict):
            raise TypeError("each report record must be a dictionary")
        # Whitelist fields: never even stringify a candidate or unknown field.
        row = {}
        for field in REPORT_FIELDS:
            value = record.get(field)
            if value is not None and type(value) not in (str, int, float, bool):
                raise ValueError(f"{field} must be a scalar report value")
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"{field} must be finite")
            if field == "wordlist" and isinstance(value, str):
                value = value.replace("\\", "/").rsplit("/", 1)[-1]
            row[field] = value
        row["possible_formats"], row["format_reason"] = _format_identification(
            row["target_hash"]
        )
        if include_candidates:
            # Only reached on an explicit, per-export opt-in (never the default path).
            candidate = record.get("recovered_candidate")
            if candidate is not None and type(candidate) is not str:
                raise ValueError("recovered_candidate must be a string")
            row["recovered_candidate"] = candidate
        prepared.append(row)
    return prepared


def _csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    # Protect every string cell, including metadata, not just selected columns.
    # Leading whitespace is guarded too because spreadsheet importers vary.
    if text and (text[0] in "=+-@\t\r\n" or text.lstrip(" \t\r\n")[:1] in {"=", "+", "-", "@"}):
        return "'" + text
    return text


def _write_csv(records: list[dict], path: Path, generated_at: str, include_candidates: bool = False) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)

        def write_row(values):
            writer.writerow([_csv_cell(value) for value in values])

        write_row(("report_title", _TITLE))
        write_row(("generated_at_utc", generated_at))
        write_row(("record_count", len(records)))
        write_row(("scope_disclaimer", _SCOPE))
        write_row(("algorithm_note", _ALGORITHM_NOTE))
        write_row(("privacy_note", _privacy_note(include_candidates)))
        write_row(("progress_note", _PROGRESS_NOTE))
        for recommendation in _RECOMMENDATIONS:
            write_row(("recommendation", recommendation))
        write_row(())
        fields = REPORT_FIELDS + _FORMAT_FIELDS + (("recovered_candidate",) if include_candidates else ())
        write_row(fields)
        for record in records:
            write_row(record[field] for field in fields)
        if not records:
            write_row(())
            write_row(("report_note", "No audit records supplied. No results are claimed."))


def _pdf_text(value: object) -> str:
    if value is None:
        return "Not recorded"
    text = str(value)
    if text == "":
        return "(empty)"
    # XML 1.0 excludes these controls, surrogates and noncharacters.
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", "\ufffd", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return escape(text, {'"': "&quot;", "'": "&#39;"}).replace("\n", "<br/>")


def _write_pdf(records: list[dict], path: Path, generated_at: str, include_candidates: bool = False) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        raise RuntimeError("PDF reports require ReportLab from the project dependencies") from None

    styles = getSampleStyleSheet()
    body = ParagraphStyle(
        "AuditBody", parent=styles["BodyText"], fontSize=9, leading=13,
        alignment=TA_LEFT, spaceAfter=7, splitLongWords=1,
    )
    value_style = ParagraphStyle(
        "AuditValue", parent=body, fontSize=7.5, leading=9.5, spaceAfter=0,
        # CJK wrapping also splits long ASCII tokens such as SHA-512 hashes.
        wordWrap="CJK", splitLongWords=1,
    )
    label_style = ParagraphStyle(
        "AuditLabel", parent=value_style, fontName="Helvetica-Bold",
    )
    record_heading_style = ParagraphStyle(
        "AuditRecordHeading", parent=styles["Heading2"], fontSize=12,
        spaceBefore=4, spaceAfter=4,
    )
    document = SimpleDocTemplate(
        str(path), pagesize=A4, rightMargin=42, leftMargin=42,
        topMargin=28, bottomMargin=34, title=_TITLE, author="Offline Hash Audit",
        pageCompression=1,
    )
    story = [
        Paragraph(_TITLE, styles["Title"]),
        Spacer(1, 6),
    ]
    if not records:
        story.append(Paragraph("No audit records supplied. No results are claimed.", body))
    for number, record in enumerate(records, 1):
        story.append(Paragraph(f"Audit record {number}", record_heading_style))
        rows = [[Paragraph("Field", label_style), Paragraph("Value", label_style)]]
        for field in REPORT_FIELDS + _FORMAT_FIELDS + (("recovered_candidate",) if include_candidates else ()):
            label = ("algorithm (operator-selected; not proven)" if field == "algorithm"
                     else "recovered_candidate (plaintext — explicit opt-in)" if field == "recovered_candidate"
                     else field)
            rows.append([
                Paragraph(_pdf_text(label), label_style),
                Paragraph(_pdf_text(record[field]), value_style),
            ])
        table = Table(
            rows, colWidths=[152, document.width - 152], repeatRows=1,
            hAlign="LEFT", splitByRow=1, splitInRow=1,
        )
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dde6ef")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f9")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LINEBELOW", (0, 0), (-1, 0), 0.5, colors.HexColor("#a4b5c5")),
        ]))
        story.extend([table, Spacer(1, 6)])
    def page_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#526070"))
        canvas.drawString(doc.leftMargin, 26, "Offline supplied data only")
        canvas.drawRightString(A4[0] - doc.rightMargin, 26, f"Page {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=page_footer, onLaterPages=page_footer)


def generate_report(records: list[dict], output_path: Path | str, report_format: str,
                    include_candidates: bool = False) -> Path:
    if not isinstance(report_format, str) or report_format.lower() not in {"csv", "pdf"}:
        raise ValueError("report_format must be csv or pdf")
    if not isinstance(output_path, (str, Path)):
        raise TypeError("output_path must be a string or Path")
    if not str(output_path) or "\x00" in str(output_path):
        raise ValueError("output_path must name a file")
    if type(include_candidates) is not bool:
        raise TypeError("include_candidates must be a boolean")
    prepared = _prepare_records(records, include_candidates=include_candidates)
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    # Resolving an existing path can briefly open it on Windows; exclude replaces.
    with _REPLACE_LOCK:
        destination = Path(output_path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=".audit-report-", suffix=".tmp", dir=destination.parent, delete=False,
        ) as stream:
            temporary = Path(stream.name)
        writer = _write_csv if report_format.lower() == "csv" else _write_pdf
        writer(prepared, temporary, generated_at, include_candidates=include_candidates)
        with _REPLACE_LOCK:
            os.replace(temporary, destination)
        return destination
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
