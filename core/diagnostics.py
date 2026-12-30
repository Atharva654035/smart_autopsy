"""Smart scan diagnostics: explains a finished scan in plain language.

Works only from what the scan recorded.  It never opens the source or any
recovered file.  Every finding is marked either "confirmed" (the scan recorded
it) or "possible" (an explanation the scan cannot prove).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from .carver import _SIGNATURES, MIN_FILE_BYTES, _bytes_to_human

if TYPE_CHECKING:
    from .report import ScanRecord

CRITICAL, WARNING, INFO = "critical", "warning", "info"
SEVERITIES = (CRITICAL, WARNING, INFO)
CONFIRMED, POSSIBLE = "confirmed", "possible"

HEALTH_GOOD = "Good"
HEALTH_ATTENTION = "Needs attention"
HEALTH_PROBLEMS = "Serious problems"

# Unreadable areas above this share of the source count as critical.
CRITICAL_UNREADABLE_SHARE = 0.01

_ALL_TYPES = tuple(ext.upper() for ext, _ in _SIGNATURES)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    certainty: str
    title: str
    detail: str
    next_step: Optional[str] = None


@dataclass(frozen=True)
class Diagnosis:
    health: str
    summary: str
    findings: Tuple[Finding, ...]   # most severe first

    def count(self, severity: str) -> int:
        return sum(item.severity == severity for item in self.findings)

    @property
    def next_steps(self) -> Tuple[str, ...]:
        steps = dict.fromkeys(item.next_step for item in self.findings if item.next_step)
        return tuple(steps) or ("No action is needed.",)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "health": self.health,
            "summary": self.summary,
            "counts": {severity: self.count(severity) for severity in SEVERITIES},
            "findings": [asdict(item) for item in self.findings],
            "recommended_next_steps": list(self.next_steps),
        }


def _percent(part: int, whole: int) -> str:
    value = 100 * part / whole
    if 0 < value < 0.1:
        return "less than 0.1%"
    if 99.9 < value < 100:
        return "more than 99.9%"
    return f"{value:.1f}%"


def _coverage(record: "ScanRecord") -> str:
    if record.bytes_scanned is None:
        return "How much of the source was read is not known."
    if not record.source_size:
        return f"{_bytes_to_human(record.bytes_scanned)} had been read."
    return (
        f"{_bytes_to_human(record.bytes_scanned)} of {_bytes_to_human(record.source_size)} "
        f"({_percent(record.bytes_scanned, record.source_size)}) had been read"
        + (" at the last progress update." if record.status == "failed" else ".")
    )


def _failure_step(error: str) -> str:
    lowered = error.lower()
    if "permission denied" in lowered:
        return "Restart Smart Autopsy with sudo, then scan again."
    if "unsafe destination" in lowered or "storage identity" in lowered:
        return "Choose an export folder on a different physical drive, then scan again."
    return (
        "Check that the source is still connected and try another cable or port. If it "
        "keeps failing, make a disk image with a tool such as ddrescue and scan the image."
    )


def diagnose(record: "ScanRecord") -> Diagnosis:
    """Analyse one finished scan."""
    findings: List[Finding] = []

    def add(code: str, severity: str, title: str, detail: str,
            next_step: Optional[str] = None, certainty: str = CONFIRMED) -> None:
        findings.append(Finding(code, severity, certainty, title, detail, next_step))

    status = record.status
    size, scanned = record.source_size, record.bytes_scanned
    unreadable = sum(item.length for item in record.unreadable_ranges)
    reasons: List[str] = []   # evidence that files may have been missed

    # ── How the scan ended ────────────────────────────────────────────────
    if status == "failed":
        error = record.error or "No error message was recorded."
        add("scan_failed", CRITICAL, "The scan stopped before it finished",
            f"Recorded error: {error}\n{_coverage(record)}", _failure_step(error))
        reasons.append("the scan stopped early")
    elif status == "cancelled":
        add("scan_cancelled", WARNING, "The scan was stopped by the user",
            f"{_coverage(record)} The rest of the source was not searched.",
            "Run the scan again and let it finish if you need full coverage.")
        reasons.append("the scan was stopped before the end")
    elif status in ("completed", "partial"):
        if size is None:
            add("size_unknown", INFO, "The size of the source is not known",
                "The scan ran until no more data was returned, but full coverage "
                "cannot be confirmed.")
        elif scanned is not None and scanned + unreadable < size:
            add("incomplete_coverage", WARNING, "The source ended earlier than expected",
                f"{_bytes_to_human(size - scanned - unreadable)} of "
                f"{_bytes_to_human(size)} was never returned by the source.",
                "Check that the source is still connected or that the image file was "
                "copied completely, then scan again.")
            reasons.append("part of the source was never read")
    else:
        add("status_unknown", WARNING, "The scan result was not recorded",
            "It is not known whether the scan finished.", "Run the scan again.")

    # ── Read errors ───────────────────────────────────────────────────────
    if record.unreadable_ranges:
        severe = bool(size) and unreadable / size > CRITICAL_UNREADABLE_SHARE
        share = f" ({_percent(unreadable, size)} of the source)" if size else ""
        errors = sorted({item.error for item in record.unreadable_ranges})
        add("unreadable_regions", CRITICAL if severe else WARNING,
            "Some areas of the source could not be read",
            f"{len(record.unreadable_ranges):,} area(s) covering "
            f"{_bytes_to_human(unreadable)}{share} could not be read. "
            f"Reported error: {'; '.join(errors[:3])}",
            "Make a disk image with a tool such as ddrescue, which retries bad areas, "
            "and scan the image. Avoid repeated scans of a failing drive.")
        add("read_error_cause", INFO, "Why areas could not be read",
            "Possible causes are a failing drive, a loose cable or a poor USB "
            "connection. The scan cannot tell which one applies.", certainty=POSSIBLE)
        reasons.append("some areas could not be read")

    # ── Files found but not saved, or damaged ─────────────────────────────
    if record.write_errors:
        full = any("no space left" in item.lower() for item in record.write_errors)
        add("files_not_saved", CRITICAL, "Some files were found but could not be saved",
            f"{len(record.write_errors):,} file(s) could not be written to the export "
            "folder. First errors:\n" + "\n".join(record.write_errors[:3]),
            ("Free some space on the export drive" if full
             else "Check that the export folder is writable and its drive is connected")
            + ", then scan again.")
        reasons.append("some files could not be saved")
    if record.skipped_incomplete:
        add("incomplete_skipped", WARNING, "Some incomplete files were not saved",
            f"{record.skipped_incomplete:,} possible file(s) were cut off because the data "
            "after them was not available.")
        reasons.append("some files were cut off by missing data")
    suspect = sum(not item.intact for item in record.files)
    if suspect:
        add("suspect_files", WARNING, "Some recovered files are damaged or incomplete",
            f"{suspect:,} of {len(record.files):,} recovered file(s) are marked Suspect. "
            "They were saved with \"_suspect\" in their names.",
            "Review the Suspect files by hand. They may open only partly or not at all.")
        add("suspect_cause", INFO, "Why files may be damaged",
            "Possible causes are that part of the file was overwritten, or that it was "
            "stored in separate pieces. The scan cannot tell which one applies.",
            certainty=POSSIBLE)
    if record.skipped_small:
        add("small_skipped", INFO, "Very small fragments were ignored",
            f"{record.skipped_small:,} fragment(s) smaller than "
            f"{_bytes_to_human(MIN_FILE_BYTES)} were found and not saved.")
        reasons.append(f"fragments under {_bytes_to_human(MIN_FILE_BYTES)} are not saved")

    # ── Optional ML fragment analysis ─────────────────────────────────────
    ml = record.ml
    if ml is not None:
        rebuilt, coverage = ml["reconstruction"], ml["coverage"]
        if ml["status"] == "completed":
            add("ml_result", INFO, "ML fragment analysis finished",
                f"{coverage['blocks_analyzed']:,} fragment(s) were classified. "
                f"{rebuilt['validated']:,} file(s) were reassembled and validated; "
                f"{rebuilt['inconclusive']:,} attempt(s) were inconclusive."
                + ("" if rebuilt["attempts"] else f" {ml['message']}"))
        else:
            add("ml_not_complete", INFO, "ML fragment analysis did not finish",
                f"{ml['message']} Conventional recovery was not affected.",
                "Install the FiFTy models to use ML fragment analysis (see README.md)."
                if ml["status"] == "unavailable" else None)
        if coverage["blocks_beyond_workspace_limit"]:
            add("ml_partial_coverage", INFO, "Part of the source was not analysed for fragments",
                f"{coverage['blocks_beyond_workspace_limit']:,} block(s) did not fit in the "
                "temporary workspace. Conventional recovery covered them as usual.")
        if rebuilt["export_errors"]:
            add("ml_not_saved", WARNING, "Some ML analysis results could not be saved",
                "\n".join(rebuilt["export_errors"][:3]),
                "Check that the export folder is writable and its drive is connected.")

    # ── What was searched for ─────────────────────────────────────────────
    unsearched = [name for name in _ALL_TYPES if name not in record.file_types]
    if record.file_types and unsearched:
        add("types_not_searched", INFO, "Not all file types were searched",
            "These supported types were not selected: " + ", ".join(unsearched) + ".",
            "Select more file types and scan again if you need them.")
        reasons.append("some file types were not selected")

    if status in ("completed", "partial") and not record.files:
        add("no_files", INFO, "No files were recovered",
            "The scan finished without saving any file.")
    if reasons or not record.files:
        detail = ("This scan recorded: " + "; ".join(reasons) + ". ") if reasons else ""
        add("missing_files", INFO, "Why expected files may be missing",
            detail + "Files may also have been overwritten, encrypted, stored in separate "
            "pieces, or saved in a format that Smart Autopsy does not recover. The scan "
            "cannot tell whether any of these apply.", certainty=POSSIBLE)

    findings.sort(key=lambda item: SEVERITIES.index(item.severity))
    worst = findings[0].severity if findings else INFO
    recovered = f"{len(record.files):,} file(s) were recovered."
    if worst == CRITICAL:
        health, text = HEALTH_PROBLEMS, "Serious problems affected this scan, so results may be incomplete."
    elif worst == WARNING:
        health, text = HEALTH_ATTENTION, "The scan has issues you should review."
    else:
        health, text = HEALTH_GOOD, "No problems were recorded during this scan."
        if status == "completed" and size is not None and scanned is not None:
            findings.insert(0, Finding(
                "full_coverage", INFO, CONFIRMED, "The whole source was read",
                f"All {_bytes_to_human(size)} was read without errors."))
    return Diagnosis(health, f"{text} {recovered}", tuple(findings))
