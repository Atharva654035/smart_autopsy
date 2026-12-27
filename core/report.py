"""Investigation reports (PDF and JSON) for a finished scan.

The report only restates what the scan recorded.  Recovered files are never
opened, hashes are copied and not recalculated, and anything the scan did not
record is shown as unavailable (``null`` in JSON).
"""

from __future__ import annotations

import io
import json
import logging
import os
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from xml.sax.saxutils import escape

from .carver import CarvedFile
from .ownership import hand_over, invoking_user, make_export_dir
from .safety import SafetyCheckError, assess_source_output
from .scanner import UnreadableRange, physical_device_snapshot, validate_physical_source

log = logging.getLogger("smart_autopsy.report")

FORMATS: Tuple[str, ...] = ("pdf", "json")
SCHEMA_VERSION: str = "1.0"
UNAVAILABLE: str = "Unavailable"

_STATUS_TEXT = {
    "completed": "Completed",
    "partial": "Partial: some source regions could not be read",
    "cancelled": "Cancelled before the whole source was scanned",
    "failed": "Failed before the whole source was scanned",
}


class ReportError(RuntimeError):
    """Raised with a user-readable message when a report cannot be produced."""


@dataclass(frozen=True)
class CaseInfo:
    """Optional details typed in by the investigator."""

    case_id: str = ""
    investigator: str = ""
    notes: str = ""


@dataclass(frozen=True)
class ScanRecord:
    """What is known about one scan.  ``None`` means not available."""

    source_path: str
    device: Optional[Dict[str, object]] = None   # lsblk record; None for images
    output_dir: Optional[str] = None
    file_types: Tuple[str, ...] = ()
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    status: Optional[str] = None
    source_size: Optional[int] = None
    bytes_scanned: Optional[int] = None
    error: Optional[str] = None
    unreadable_ranges: Tuple[UnreadableRange, ...] = ()
    files: Tuple[CarvedFile, ...] = ()


# ─────────────────────────────────────────────────────────────────────────────
# Report content (shared by both formats)
# ─────────────────────────────────────────────────────────────────────────────

def _time(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat(timespec="seconds") if value else None


def _file_entry(item: CarvedFile) -> Dict[str, Any]:
    return {
        "filename": item.name or None,
        "file_type": item.file_type or None,
        "size_bytes": item.size_bytes or None,   # recovered files are never empty
        "disk_offset": item.offset_int if item.offset_hex else None,
        "disk_offset_hex": item.offset_hex or None,
        "recovery_status": item.condition,
        "md5": item.md5 or None,
        "sha256": item.sha256 or None,
        "location": item.export_path or None,
    }


def _notices(record: ScanRecord) -> List[str]:
    notices = [
        "Hashes were computed when each file was recovered. They were not "
        "recalculated for this report.",
        "Status OK means no damage was detected. It does not prove that the "
        "contents are complete or unaltered. Suspect means the file is damaged "
        "or incomplete.",
        "This report summarises the output of a software tool. It is not a "
        "chain-of-custody record and makes no claim of legal admissibility.",
    ]
    if record.status == "failed":
        notices.append(
            "The scan ended with an error. The bytes-scanned figure is the last "
            "progress update, and files saved just before the error may be missing "
            "from this report."
        )
    return notices


def build_report(record: ScanRecord, case: CaseInfo, generated_at: datetime) -> Dict[str, Any]:
    """Return the report as JSON-compatible data."""
    device = record.device
    by_status = Counter(item.condition for item in record.files)
    by_type = Counter(item.file_type or UNAVAILABLE for item in record.files)
    return {
        "report": {
            "schema_version": SCHEMA_VERSION,
            "tool": "Smart Autopsy",
            "generated_at": _time(generated_at),
            "null_means": "unavailable",
        },
        "case": {
            "case_id": case.case_id.strip() or None,
            "investigator": case.investigator.strip() or None,
            "notes": case.notes if case.notes.strip() else None,
        },
        "source": {
            "kind": "physical_device" if device is not None else "disk_image",
            "path": record.source_path,
            "size_bytes": record.source_size,
            "device": None if device is None else {
                key: device.get(key) or None
                for key in ("type", "transport", "vendor", "model", "serial",
                            "physical_path", "major_minor")
            },
        },
        "scan": {
            "status": record.status,
            "started_at": _time(record.started_at),
            "completed_at": _time(record.finished_at),
            "duration_seconds": (
                None if record.duration_seconds is None
                else round(record.duration_seconds, 3)
            ),
            "bytes_scanned": record.bytes_scanned,
            "file_types_searched": list(record.file_types) or None,
            "output_directory": record.output_dir,
            "error": record.error,
            "unreadable_regions": [
                {"offset": item.offset, "length": item.length, "error": item.error}
                for item in record.unreadable_ranges
            ],
        },
        "summary": {
            "total_recovered_files": len(record.files),
            "by_recovery_status": {
                "OK": by_status["OK"], "Suspect": by_status["Suspect"],
            },
            "by_file_type": dict(sorted(by_type.items())),
        },
        "recovered_files": [_file_entry(item) for item in record.files],
        "notices": _notices(record),
    }


def render_json(report: Dict[str, Any]) -> bytes:
    # ASCII escapes keep the file valid even for paths that are not valid UTF-8.
    return (json.dumps(report, indent=2, allow_nan=False) + "\n").encode("ascii")


# ─────────────────────────────────────────────────────────────────────────────
# PDF
# ─────────────────────────────────────────────────────────────────────────────

_DEJAVU_DIRS = ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu")


def _register_fonts() -> Tuple[str, str]:
    """Return (regular, bold) font names, preferring DejaVu for its coverage."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFError, TTFont

    candidates = [
        (os.path.join(folder, "DejaVuSans.ttf"), os.path.join(folder, "DejaVuSans-Bold.ttf"))
        for folder in _DEJAVU_DIRS
    ]
    candidates.append(("Vera.ttf", "VeraBd.ttf"))   # shipped with reportlab
    for regular, bold in candidates:
        try:
            pdfmetrics.registerFont(TTFont("Report", regular))
            pdfmetrics.registerFont(TTFont("Report-Bold", bold))
            return "Report", "Report-Bold"
        except (TTFError, OSError):
            continue
    raise ReportError("No usable font was found for the PDF report.")


def render_pdf(report: Dict[str, Any]) -> bytes:
    """Lay out *report* (from ``build_report``) as a PDF."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.pdfbase import pdfmetrics
        from reportlab.platypus import (
            LongTable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
        )
    except ImportError as exc:
        raise ReportError(
            "PDF reports need the 'reportlab' package. Install it with:\n"
            "    pip install -r requirements.txt\n"
            "JSON reports work without it."
        ) from exc

    regular, bold = _register_fonts()
    glyphs = pdfmetrics.getFont(regular).face.charToGlyph
    replaced = False

    def text(value: Any) -> str:
        """Escape *value*; show characters the font lacks as code points."""
        nonlocal replaced
        if value is None or value == "":
            return UNAVAILABLE
        out = []
        for char in str(value):
            if ord(char) in glyphs and char.isprintable():
                out.append(char)
            else:
                replaced = True
                out.append(f"\\u{{{ord(char):X}}}")
        return escape("".join(out))

    def size(value: Optional[int]) -> str:
        return UNAVAILABLE if value is None else f"{value:,} bytes"

    body = ParagraphStyle("body", fontName=regular, fontSize=8.5, leading=11.5)
    cell = ParagraphStyle("cell", parent=body, fontSize=7, leading=9)
    head = ParagraphStyle("head", parent=cell, fontName=bold, textColor=colors.white)
    label = ParagraphStyle("label", parent=body, fontName=bold)
    title = ParagraphStyle("title", parent=body, fontName=bold, fontSize=17, leading=22)
    section = ParagraphStyle(
        "section", parent=body, fontName=bold, fontSize=11, leading=14,
        spaceBefore=12, spaceAfter=5, textColor=colors.HexColor("#1F4E79"), keepWithNext=1,
    )
    grid = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B8C4CE")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]

    page = landscape(A4)
    margin = 36
    width = page[0] - 2 * margin

    def fields(rows: Iterable[Tuple[str, str]]) -> Table:
        """Two-column table; the values are already escaped."""
        data = [[Paragraph(name, label), Paragraph(value, body)] for name, value in rows]
        return Table(data, colWidths=[150, width - 150], splitInRow=1, style=TableStyle(
            grid + [("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EEF2F6"))]
        ))

    def listing(headings: List[str], rows: List[list], widths: List[float]) -> LongTable:
        """Table that repeats its header and may span pages, even within a row."""
        return LongTable(
            [[Paragraph(name, head) for name in headings]] + rows,
            colWidths=widths, repeatRows=1, splitInRow=1,
            style=TableStyle(grid + [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4E79")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FA")]),
            ]),
        )

    case, source, scan = report["case"], report["source"], report["scan"]
    summary, files = report["summary"], report["recovered_files"]
    generated = text(report["report"]["generated_at"])

    story: list = [
        Paragraph("Forensic Investigation Report", title),
        Paragraph(f"Generated by Smart Autopsy on {generated}", body),
        Paragraph("Case", section),
        fields([("Case ID", text(case["case_id"])),
                ("Investigator", text(case["investigator"]))]),
        Paragraph("Investigation notes", section),
    ]
    # Outside a table, so that long notes flow over several pages.
    for line in (case["notes"] or UNAVAILABLE).splitlines():
        story.append(Paragraph(text(line.replace("\t", "    ")), body) if line.strip()
                     else Spacer(1, 6))

    device = source["device"]
    rows = [
        ("Source type", "Physical device" if device is not None else "Disk image"),
        ("Path", text(source["path"])),
        ("Size", size(source["size_bytes"])),
    ]
    if device is not None:
        rows += [(name, text(device[key])) for name, key in (
            ("Device type", "type"), ("Transport", "transport"), ("Vendor", "vendor"),
            ("Model", "model"), ("Serial number", "serial"),
            ("Physical disk", "physical_path"), ("Device number", "major_minor"),
        )]
    story += [Paragraph("Source", section), fields(rows)]

    seconds = scan["duration_seconds"]
    duration = UNAVAILABLE
    if seconds is not None:
        minutes, rest = divmod(seconds, 60)
        hours, minutes = divmod(int(minutes), 60)
        duration = f"{hours:02d}:{minutes:02d}:{rest:06.3f} (hh:mm:ss)"
    types = scan["file_types_searched"]
    story += [Paragraph("Scan", section), fields([
        ("Result", text(_STATUS_TEXT.get(scan["status"], scan["status"]))),
        ("Started", text(scan["started_at"])),
        ("Completed" if scan["status"] in ("completed", "partial") else "Ended",
         text(scan["completed_at"])),
        ("Duration", duration),
        ("Bytes scanned", size(scan["bytes_scanned"])),
        ("File types searched", text(", ".join(types) if types else None)),
        ("Recovery folder", text(scan["output_directory"])),
        ("Scan error", text(scan["error"]) if scan["error"] else "None reported"),
        ("Unreadable regions", f"{len(scan['unreadable_regions']):,} reported"),
    ])]
    if scan["unreadable_regions"]:
        story += [Paragraph("Unreadable regions", section), listing(
            ["Offset", "Length", "Error"],
            [[Paragraph(f"0x{item['offset']:08X}", cell), Paragraph(size(item["length"]), cell),
              Paragraph(text(item["error"]), cell)] for item in scan["unreadable_regions"]],
            [130, 130, width - 260],
        )]

    by_type = ", ".join(f"{text(kind)}: {count:,}"
                        for kind, count in summary["by_file_type"].items())
    story += [Paragraph("Recovery summary", section), fields([
        ("Total recovered files", f"{summary['total_recovered_files']:,}"),
        ("Status OK", f"{summary['by_recovery_status']['OK']:,}"),
        ("Status Suspect", f"{summary['by_recovery_status']['Suspect']:,}"),
        ("By file type", by_type or "None"),
    ]), Paragraph("Recovered evidence", section)]
    if files:
        def digest(value: Optional[str]) -> str:
            return f'<font name="Courier" size="6.5">{text(value)}</font>'

        story.append(listing(
            ["No.", "Filename", "Type", "Size", "Disk offset", "Status",
             "MD5 / SHA-256", "Recovered file location"],
            [[Paragraph(value, cell) for value in (
                str(number), text(item["filename"]), text(item["file_type"]),
                size(item["size_bytes"]), text(item["disk_offset_hex"]),
                text(item["recovery_status"]),
                f"MD5<br/>{digest(item['md5'])}<br/>SHA-256<br/>{digest(item['sha256'])}",
                text(item["location"]),
            )] for number, item in enumerate(files, start=1)],
            [32, 112, 36, 66, 72, 44, 262, width - 624],
        ))
    else:
        story.append(Paragraph("No files were recovered.", body))

    story.append(Paragraph("Notes on this report", section))
    notices = list(report["notices"])
    if replaced:
        notices.append(
            "Characters that the PDF font cannot show appear as \\u{code}. "
            "The JSON report keeps the original text."
        )
    story += [Paragraph(f"• {text(item)}", body) for item in notices]

    footer = f"Smart Autopsy  |  Case ID: {case['case_id'] or UNAVAILABLE}"
    footer = "".join(c if ord(c) in glyphs and c.isprintable() else "?" for c in footer)
    if len(footer) > 110:
        footer = footer[:109] + "…"

    def draw_footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont(regular, 7)
        canvas.drawString(margin, 20, footer)
        canvas.drawRightString(page[0] - margin, 20, f"Page {doc.page}")
        canvas.restoreState()

    output = io.BytesIO()
    SimpleDocTemplate(
        output, pagesize=page, leftMargin=margin, rightMargin=margin,
        topMargin=margin, bottomMargin=margin,
        title="Forensic Investigation Report", creator="Smart Autopsy",
        author=case["investigator"] or "",
    ).build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return output.getvalue()


# ─────────────────────────────────────────────────────────────────────────────
# Safe export
# ─────────────────────────────────────────────────────────────────────────────

def _check_destination(record: ScanRecord, destination: str) -> None:
    """Prove that *destination* is not on the evidence source, or raise."""
    if record.device is not None:
        # /dev names can be reassigned after a scan.  Comparing against some
        # other disk would let a report through onto the real evidence.
        current = validate_physical_source(record.source_path)
        if physical_device_snapshot(current) != physical_device_snapshot(record.device):
            raise SafetyCheckError(
                f"{record.source_path} is no longer the device that was scanned."
            )
    assess_source_output(record.source_path, destination)


def _write_new_files(destination: str, stem: str, contents: Dict[str, bytes]) -> List[str]:
    """Write every format under one new name, or nothing at all."""
    owner = invoking_user()
    for attempt in range(1, 1000):
        name = stem if attempt == 1 else f"{stem}_{attempt}"
        written: List[str] = []
        try:
            for extension, data in contents.items():
                path = os.path.join(destination, f"{name}.{extension}")
                # O_EXCL: never overwrite evidence or an earlier report.
                fd = os.open(
                    path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                    0o600,
                )
                written.append(path)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    if owner is not None:
                        hand_over(handle.fileno(), owner)
            return written
        except OSError as exc:
            for path in written:   # only files created by this attempt
                try:
                    os.unlink(path)
                except OSError:
                    log.warning("Could not remove incomplete report %s", path)
            if not isinstance(exc, FileExistsError):
                raise
    raise ReportError("Could not find an unused report filename.")


def generate_report(
    record: ScanRecord, case: CaseInfo, formats: Iterable[str], destination: str
) -> List[str]:
    """Write the requested formats into *destination* and return their paths.

    Raises ReportError with a user-readable message if anything goes wrong.
    """
    wanted = [name for name in FORMATS if name in set(formats)]
    if not wanted:
        raise ReportError("Select at least one report format.")
    if not destination.strip():
        raise ReportError("Choose a folder for the report.")
    destination = os.path.abspath(os.path.expanduser(destination))

    generated_at = datetime.now().astimezone()
    case_part = re.sub(r"[^A-Za-z0-9._-]+", "_", case.case_id).strip("._")[:60]
    stem = "_".join(filter(None, (
        "SmartAutopsy_Report", case_part, generated_at.strftime("%Y%m%d_%H%M%S")
    )))
    try:
        _check_destination(record, destination)
        report = build_report(record, case, generated_at)
        renderers = {"pdf": render_pdf, "json": render_json}
        contents = {name: renderers[name](report) for name in wanted}

        make_export_dir(destination, invoking_user())
        # Check again: the folder may resolve elsewhere now that it exists.
        _check_destination(record, destination)
        paths = _write_new_files(destination, stem, contents)
    except ReportError:
        raise
    except SafetyCheckError as exc:
        raise ReportError(f"The report was not written, to protect the evidence.\n\n{exc}") from exc
    except OSError as exc:
        raise ReportError(f"The report could not be written to {destination}:\n{exc}") from exc
    except Exception as exc:  # noqa: BLE001
        log.exception("Report generation failed")
        raise ReportError(f"The report could not be generated: {exc}") from exc
    log.info("Report written: %s", ", ".join(paths))
    return paths
