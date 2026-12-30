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
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from xml.sax.saxutils import escape

from .audit import AuditHistory
from .carver import CarvedFile
from .diagnostics import CONFIRMED, diagnose
from .ownership import hand_over, invoking_user, make_export_dir
from .safety import SafetyCheckError, assess_source_output
from .scanner import UnreadableRange, physical_device_snapshot, validate_physical_source

log = logging.getLogger("smart_autopsy.report")

FORMATS: Tuple[str, ...] = ("pdf", "json")
SCHEMA_VERSION: str = "1.1"
ML_SCHEMA_VERSION: str = "1.2"   # used only when there is an ML analysis section
UNAVAILABLE: str = "Unavailable"
LOGO_PATH: str = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "logo.png"
)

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
    investigation_id: Optional[str] = None
    write_errors: Tuple[str, ...] = ()           # files found but not saved
    skipped_small: Optional[int] = None
    skipped_incomplete: Optional[int] = None
    ml: Optional[Dict[str, Any]] = None          # core.ml summary; None if not used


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


def _notices(record: ScanRecord, audit: Optional[AuditHistory]) -> List[str]:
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
            "progress update."
        )
    if audit is None:
        notices.append("The audit history could not be read for this report.")
    else:
        notices.append(
            "The audit history covers events up to the moment this report was generated. "
            "The log is append-only within Smart Autopsy but is not tamper-proof."
        )
        if audit.missing_entries:
            notices.append(
                f"{audit.missing_entries} audit entries of this investigation are missing."
            )
        if audit.unreadable_lines:
            notices.append(
                f"The audit log file contains {audit.unreadable_lines} unreadable line(s), "
                "which may belong to this or another investigation."
            )
    return notices


def build_report(
    record: ScanRecord, case: CaseInfo, generated_at: datetime,
    audit: Optional[AuditHistory] = None,
) -> Dict[str, Any]:
    """Return the report as JSON-compatible data."""
    if record.ml is not None:
        return _with_ml(record, build_report(replace(record, ml=None), case, generated_at, audit))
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
        "investigation": {
            "investigation_id": record.investigation_id,
            "started_at": audit.entries[0]["timestamp"] if audit and audit.entries else None,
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
            "total_recovered_bytes": sum(item.size_bytes for item in record.files),
            "files_not_saved": len(record.write_errors),
            "small_fragments_skipped": record.skipped_small,
            "incomplete_files_skipped": record.skipped_incomplete,
        },
        "diagnostics": diagnose(record).to_dict(),
        "recovered_files": [_file_entry(item) for item in record.files],
        "audit_history": None if audit is None else {
            "missing_entries": audit.missing_entries,
            "unreadable_log_lines": audit.unreadable_lines,
            "entries": list(audit.entries),
        },
        "notices": _notices(record, audit),
    }


def _with_ml(record: ScanRecord, report: Dict[str, Any]) -> Dict[str, Any]:
    """Add the optional ML section to a report.  Everything else stays the same."""
    report["report"]["schema_version"] = ML_SCHEMA_VERSION
    report["diagnostics"] = diagnose(record).to_dict()
    report["ml_analysis"] = record.ml
    report["notices"] += [
        "The recovered files and the recovery summary cover conventional recovery only. "
        "ML-assisted reconstructions are listed separately.",
        "A classification score is a model's confidence in the type of one fragment. It is "
        "not a probability that fragments belong together or that a file is genuine.",
        "ML-assisted reconstructions were joined from separate areas of the source. They "
        "were accepted because the file format's own checksums match, not because of "
        "classification scores.",
    ]
    return report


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


def _load_logo(max_pixels: int) -> Optional[Any]:
    """Return the project logo scaled to fit *max_pixels*, or None."""
    from PIL import Image
    from reportlab.lib.utils import ImageReader

    try:
        with Image.open(LOGO_PATH) as original:
            logo = original.convert("RGBA")
    except (OSError, ValueError) as exc:
        log.warning("Report logo unavailable (%s): %s", LOGO_PATH, exc)
        return None
    logo.thumbnail((max_pixels, max_pixels), Image.LANCZOS)   # keeps the aspect ratio
    return ImageReader(logo)


def render_pdf(report: Dict[str, Any]) -> bytes:
    """Lay out *report* (from ``build_report``) as a PDF."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfgen.canvas import Canvas
        from reportlab.platypus import (
            CondPageBreak, Flowable, LongTable, Paragraph, SimpleDocTemplate, Spacer,
            Table, TableStyle,
        )
    except ImportError as exc:
        raise ReportError(
            "PDF reports need the Python package 'reportlab', which is not installed.\n"
            "JSON reports work without it."
        ) from exc

    regular, bold = _register_fonts()
    glyphs = pdfmetrics.getFont(regular).face.charToGlyph
    replaced = False

    def showable(char: str) -> bool:
        """Whether the PDF can both draw *char* and keep it as readable text.

        reportlab writes an invalid text mapping for code points above U+FFFF,
        so those would be lost on search or copy even if the font has a glyph.
        """
        return ord(char) <= 0xFFFF and ord(char) in glyphs and char.isprintable()

    def text(value: Any) -> str:
        """Escape *value*; show unsupported characters as code points."""
        nonlocal replaced
        if value is None or value == "":
            return UNAVAILABLE
        out = []
        for char in str(value):
            if showable(char):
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
    header_space = 58
    width = page[0] - 2 * margin
    navy = colors.HexColor("#1F4E79")
    # See-through shading, so that the watermark shows behind tables too.
    shade = colors.Color(0.12, 0.31, 0.47, alpha=0.08)
    stripe = colors.Color(0.12, 0.31, 0.47, alpha=0.04)

    def fields(rows: Iterable[Tuple[str, str]]) -> Table:
        """Two-column table; the values are already escaped."""
        data = [[Paragraph(name, label), Paragraph(value, body)] for name, value in rows]
        return Table(data, colWidths=[150, width - 150], splitInRow=1, style=TableStyle(
            grid + [("BACKGROUND", (0, 0), (0, -1), shade)]
        ))

    def short(value: Any) -> Any:
        """Cell for a short, plain value.  Much faster to lay out than a paragraph."""
        value = str(value)
        return value if re.fullmatch(r"[A-Za-z0-9 :.+-]{1,30}", value) else Paragraph(
            text(value), cell)

    def listing(headings: List[str], rows: List[list], widths: List[float]) -> LongTable:
        """Table that repeats its header and may span pages, even within a row."""
        return LongTable(
            [[Paragraph(name, head) for name in headings]] + rows,
            colWidths=widths, repeatRows=1, splitInRow=1,
            style=TableStyle(grid + [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [None, stripe]),
                ("FONT", (0, 1), (-1, -1), regular, 7, 9),
            ]),
        )

    # Placed before a listing, so that its first short row is not cut in two.
    room = CondPageBreak(110)

    case, source, scan = report["case"], report["source"], report["scan"]
    summary, files = report["summary"], report["recovered_files"]
    generated = text(report["report"]["generated_at"])
    investigation, diagnosis = report["investigation"], report["diagnostics"]
    audit = report["audit_history"]

    small_logo, big_logo = _load_logo(260), _load_logo(700)

    def draw_logo(canvas, image, x: float, y: float, height: float) -> float:
        """Draw *image* with its lower left corner at x, y; return its width."""
        pixels = image.getSize()
        drawn = height * pixels[0] / pixels[1]
        canvas.drawImage(image, x, y, drawn, height, mask="auto")
        return drawn

    class Logo(Flowable):
        def wrap(self, *_):
            return 72, 72

        def draw(self):
            draw_logo(self.canv, small_logo, 0, 0, 72)

    heading = [
        Paragraph("Forensic Investigation Report", title),
        Paragraph(f"Generated by Smart Autopsy on {generated}", body),
        Paragraph(f"Investigation ID: {text(investigation['investigation_id'])}", body),
    ]
    story: list = [Table(
        [[Logo() if small_logo else "", heading]],
        colWidths=[84 if small_logo else 0.1, None],
        style=TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                          ("LEFTPADDING", (0, 0), (-1, -1), 0)]),
    )] + [
        Paragraph("Investigation", section),
        fields([("Investigation ID", text(investigation["investigation_id"])),
                ("Investigation started", text(investigation["started_at"])),
                ("Case ID", text(case["case_id"])),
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
        story += [room, Paragraph("Unreadable regions", section), listing(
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
        ("Total recovered size", size(summary["total_recovered_bytes"])),
        ("Files found but not saved", f"{summary['files_not_saved']:,}"),
        ("Small fragments skipped", text(summary["small_fragments_skipped"])),
        ("Incomplete files skipped", text(summary["incomplete_files_skipped"])),
    ])]

    counts = diagnosis["counts"]
    story += [Paragraph("Smart scan diagnostics", section), fields([
        ("Scan health", text(diagnosis["health"])),
        ("Summary", text(diagnosis["summary"])),
        ("Findings", f"{counts['critical']} critical, {counts['warning']} warning, "
                     f"{counts['info']} information"),
        ("Recommended next steps", "<br/>".join(
            f"{number}. {text(step)}"
            for number, step in enumerate(diagnosis["recommended_next_steps"], start=1))),
    ]), Spacer(1, 8), room, listing(
        ["Severity", "Certainty", "Finding", "Details"],
        [[Paragraph(value, cell) for value in (
            text(item["severity"].capitalize()),
            "Confirmed" if item["certainty"] == CONFIRMED else "Possible explanation",
            text(item["title"]),
            "<br/>".join(text(line) for line in item["detail"].splitlines()),
        )] for item in diagnosis["findings"]],
        [60, 90, 200, width - 350],
    ), room, Paragraph("Recovered evidence", section)]
    if files:
        def digest(value: Optional[str]) -> str:
            return f'<font name="Courier" size="6.5">{text(value)}</font>'

        story.append(listing(
            ["No.", "Filename", "Type", "Size", "Disk offset", "Status",
             "MD5 / SHA-256", "Recovered file location"],
            [[
                short(number), Paragraph(text(item["filename"]), cell),
                Paragraph(text(item["file_type"]), cell),
                Paragraph(size(item["size_bytes"]), cell),
                Paragraph(text(item["disk_offset_hex"]), cell),
                short(item["recovery_status"]),
                Paragraph(f"MD5<br/>{digest(item['md5'])}<br/>"
                          f"SHA-256<br/>{digest(item['sha256'])}", cell),
                Paragraph(text(item["location"]), cell),
            ] for number, item in enumerate(files, start=1)],
            [32, 112, 36, 66, 72, 44, 262, width - 624],
        ))
    else:
        story.append(Paragraph("No files were recovered.", body))

    ml = report.get("ml_analysis")
    if ml is not None:
        model, coverage = ml["model"], ml["coverage"]
        kinds, rebuilt = ml["classification"], ml["reconstruction"]
        index = kinds["fragment_list"]
        story += [room, Paragraph("ML fragment analysis (separate from conventional recovery)",
                                  section), fields([
            ("Result", text(f"{(ml['status'] or UNAVAILABLE).capitalize()}: {ml['message']}")),
            ("Model", UNAVAILABLE if model is None else text(
                f"{model['name']} {model['version']}, {model['file']}, scenario "
                f"{model['scenario']}, {model['classes']} types")),
            ("Model SHA-256", text(model["sha256"] if model else None)),
            ("Fragments classified", f"{coverage['blocks_analyzed']:,} blocks of "
                                     f"{coverage['block_size']:,} bytes"),
            ("Not classified", f"{coverage['blocks_blank']:,} blank, "
                               f"{coverage['blocks_incomplete']:,} incomplete, "
                               f"{coverage['blocks_failed']:,} failed, "
                               f"{coverage['blocks_beyond_workspace_limit']:,} beyond the "
                               "workspace limit"),
            ("Predicted types", text(", ".join(
                f"{kind}: {count:,}" for kind, count in kinds["predicted_types"].items()))),
            ("Uncertain fragments", f"{kinds['uncertain_fragments']:,} with a best score below "
                                    f"{kinds['candidate_score']}"),
            ("Full fragment list", text(index["location"] if index else None)),
            ("Reconstruction attempts", f"{rebuilt['attempts']:,} ({rebuilt['validated']:,} "
                                        f"validated, {rebuilt['inconclusive']:,} inconclusive, "
                                        f"{rebuilt['stored_in_one_piece']:,} not fragmented)"),
            ("Files not saved", text("; ".join(rebuilt["export_errors"]) or "None")),
        ])]
        story += [room, Paragraph("ML-assisted reconstructions", section)]
        if ml["reconstructed_files"]:
            story.append(listing(
                ["Filename", "Type", "Size", "Fragments (disk offset + length)",
                 "Classification evidence", "Method and validation", "MD5 / SHA-256"],
                [[Paragraph(value, cell) for value in (
                    text(item["filename"]), text(item["file_type"]), size(item["size_bytes"]),
                    f"{item['fragment_count']:,} fragments<br/>" + "<br/>".join(
                        f"0x{part['disk_offset']:08X} + {part['length']:,}"
                        for part in item["fragments"]),
                    "<br/>".join(text(
                        ", ".join(f"{kind} {count}" for kind, count
                                  in part["predicted_types"].items())
                        + f" (mean score {part['mean_top_score']})")
                        for part in item["classification_evidence"]),
                    f"{text(item['reconstruction_method'])}<br/>"
                    f"Status: {text(item['validation_status'])}<br/>"
                    + "<br/>".join(f"• {text(check)}" for check in item["validation_checks"])
                    + "<br/>Missing or damaged regions: "
                    + text(item["missing_or_damaged_regions"] or "none"),
                    f"MD5<br/>{text(item['md5'])}<br/>SHA-256<br/>{text(item['sha256'])}",
                )] for item in ml["reconstructed_files"]],
                [92, 32, 56, 120, 130, 160, width - 590],
            ))
        else:
            story.append(Paragraph("No file was reconstructed.", body))
        if ml["inconclusive_attempts"]:
            story += [room, Paragraph("Inconclusive reconstruction attempts", section), listing(
                ["Type", "Start offset", "Verified so far", "Reason"],
                [[Paragraph(value, cell) for value in (
                    text(item["file_type"]),
                    text(None if item["start_offset"] is None
                         else f"0x{item['start_offset']:08X}"),
                    f"{item['verified_bytes']:,} bytes", text(item["reason"]),
                )] for item in ml["inconclusive_attempts"]],
                [50, 100, 100, width - 250],
            )]
        if kinds["candidate_runs"]:
            shown = kinds["candidate_runs"][:100]
            story += [room, Paragraph(
                f"Classified fragments awaiting reconstruction ({len(shown):,} of "
                f"{kinds['candidate_run_total']:,} areas)", section), listing(
                ["Predicted type", "Disk offset", "Blocks", "Mean score"],
                [[Paragraph(text(value), cell) for value in (
                    item["type"], f"0x{item['offset']:08X}", item["blocks"], item["mean_score"],
                )] for item in shown], [100, 130, 100, width - 330],
            )]

    def describe(details: Dict[str, Any]) -> str:
        parts = []
        for key, value in details.items():
            if value is None or value == "" or value == []:
                continue
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False)
            parts.append(f"{text(key.replace('_', ' '))}: {text(value)}")
        return "; ".join(parts)

    story += [room, Paragraph("Investigation audit history", section)]
    if audit is None:
        story.append(Paragraph(UNAVAILABLE, body))
    elif not audit["entries"]:
        story.append(Paragraph("No audit events were recorded.", body))
    else:
        story.append(listing(
            ["No.", "Time", "Event", "Result", "Description", "Details"],
            [[
                short(item["sequence"]), short(item["timestamp"]),
                short(item["event"].replace("_", " ").capitalize()), short(item["result"]),
                Paragraph(text(" ".join(item["description"].split())), cell),
                Paragraph(describe(item["details"]), cell),
            ] for item in audit["entries"]],
            [32, 124, 96, 56, 200, width - 508],
        ))

    story.append(Paragraph("Notes on this report", section))
    notices = list(report["notices"])
    if replaced:
        notices.append(
            "Characters that the PDF cannot show reliably appear as \\u{code}. "
            "The JSON report keeps the original text."
        )
    story += [Paragraph(f"• {text(item)}", body) for item in notices]

    def one_line(value: str, limit: int) -> str:
        value = "".join(c if showable(c) else "?" for c in value)
        return value if len(value) <= limit else value[:limit - 1] + "…"

    footer = one_line(f"Smart Autopsy  |  Case ID: {case['case_id'] or UNAVAILABLE}", 110)
    identity = one_line(
        f"Investigation: {investigation['investigation_id'] or UNAVAILABLE}", 80)

    def decorate(canvas, doc) -> None:
        """Watermark, header and footer.  Drawn first, so it is behind the text."""
        canvas.saveState()
        canvas.setFillAlpha(0.06)
        if big_logo is not None:
            drawn = 340
            aspect = big_logo.getSize()[0] / big_logo.getSize()[1]
            draw_logo(canvas, big_logo, (page[0] - drawn * aspect) / 2,
                      (page[1] - drawn) / 2, drawn)
        else:
            canvas.setFont(bold, 80)
            canvas.translate(page[0] / 2, page[1] / 2)
            canvas.rotate(30)
            canvas.drawCentredString(0, -25, "SMART AUTOPSY")
        canvas.restoreState()

        canvas.saveState()
        top = page[1] - 42
        x = margin
        if small_logo is not None and doc.page > 1:   # page 1 has the large logo
            x += draw_logo(canvas, small_logo, margin, top + 4, 26) + 8
        canvas.setFillColor(navy)
        canvas.setFont(bold, 9)
        canvas.drawString(x, top + 13, "SMART AUTOPSY  |  Forensic Investigation Report")
        canvas.setFont(regular, 7)
        canvas.drawRightString(page[0] - margin, top + 13, identity)
        canvas.setStrokeColor(navy)
        canvas.setLineWidth(0.8)
        canvas.line(margin, top, page[0] - margin, top)
        canvas.setLineWidth(0.4)
        canvas.line(margin, 32, page[0] - margin, 32)
        canvas.drawString(margin, 20, footer)
        canvas.restoreState()

    class NumberedCanvas(Canvas):
        """Adds "Page X of Y" once the number of pages is known."""

        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._pages: List[dict] = []

        def showPage(self) -> None:
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            for number, state in enumerate(self._pages, start=1):
                self.__dict__.update(state)
                self.setFont(regular, 7)
                self.setFillColor(navy)
                self.drawRightString(
                    page[0] - margin, 20, f"Page {number} of {len(self._pages)}")
                super().showPage()
            super().save()

    output = io.BytesIO()
    SimpleDocTemplate(
        output, pagesize=page, leftMargin=margin, rightMargin=margin,
        topMargin=header_space, bottomMargin=40,
        title="Forensic Investigation Report", creator="Smart Autopsy",
        author=case["investigator"] or "",
    ).build(story, onFirstPage=decorate, onLaterPages=decorate, canvasmaker=NumberedCanvas)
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
    record: ScanRecord, case: CaseInfo, formats: Iterable[str], destination: str,
    audit: Optional[AuditHistory] = None,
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

    # One timestamp for the filename and for every format's content.
    generated_at = datetime.now()
    if generated_at.tzinfo is None:   # keep a zone that is already known
        generated_at = generated_at.astimezone()
    case_part = re.sub(r"[^A-Za-z0-9._-]+", "_", case.case_id).strip("._")[:60]
    stem = "_".join(filter(None, (
        "SmartAutopsy_Report", case_part, generated_at.strftime("%Y%m%d_%H%M%S")
    )))
    try:
        _check_destination(record, destination)
        report = build_report(record, case, generated_at, audit)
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
