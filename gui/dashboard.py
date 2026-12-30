"""
smart_autopsy/gui/dashboard.py
══════════════════════════════════════════════════════════════════════════════
Forensic Dashboard — CustomTkinter UI
Smart Autopsy | Digital Forensics Platform

UI layout
─────────────────────────────────────────────────────────────────
 ┌─────────────────────────────────────────────────────────────┐
 │  HEADER  — logo · title · root-privilege badge              │
 ├────────────────────────┬────────────────────────────────────┤
 │  LEFT PANEL            │  RIGHT PANEL                       │
 │  • Target selection    │  • Recovered files table           │
 │    (drive dropdown /   │    (scrollable, real-time)         │
 │     image browser)     │                                    │
 │  • Destination picker  │                                    │
 │  • Scan controls       │                                    │
 │  • Progress bar        │                                    │
 │  • Status label        │                                    │
 └────────────────────────┴────────────────────────────────────┘
 ┌─────────────────────────────────────────────────────────────┐
 │  FOOTER  — session stats · elapsed time                     │
 └─────────────────────────────────────────────────────────────┘

Threading model
───────────────
carve_stream() is executed inside a daemon threading.Thread.  All UI updates
from that thread are marshalled through CTk's after() mechanism to stay on
the main thread and satisfy Tk's single-thread requirement.

Author : Smart Autopsy Engineering Team
Python : 3.9+
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
import tkinter as tk
from dataclasses import replace
from datetime import datetime
from tkinter import filedialog, messagebox
from typing import Any, Dict, List, Optional, Tuple

from PIL import Image

import customtkinter as ctk

from core import audit
from core.audit import AuditLog
from core.scanner import (
    DriveScanner,
    UnreadableRange,
    is_block_device_path,
    is_ewf_image,
    list_physical_drives,
    validate_physical_source,
)
from core.carver  import (
    _SIGNATURES,
    CarveScanFailure,
    CarvedFile,
    FileCarver,
    SafetyViolationError,
)
from core.diagnostics import (
    CONFIRMED,
    CRITICAL,
    HEALTH_ATTENTION,
    HEALTH_GOOD,
    HEALTH_PROBLEMS,
    INFO,
    WARNING,
    Diagnosis,
    diagnose,
)
from core.ml import pipeline as ml_pipeline
from core.ml.fifty_adapter import DEFAULT_MODEL, MODELS
from core.ownership import default_export_dir
from core.report import CaseInfo, ReportError, ScanRecord, generate_report
from core.safety import SafetyCheckError, assess_source_output
from core.version import __version__

log = logging.getLogger("smart_autopsy.dashboard")

# ─────────────────────────────────────────────────────────────────────────────
# CustomTkinter global theme
# ─────────────────────────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ─────────────────────────────────────────────────────────────────────────────
# Palette — all colours defined in one place
# ─────────────────────────────────────────────────────────────────────────────
C = {
    # Backgrounds
    "bg_root":      "#0D1117",
    "bg_panel":     "#161B22",
    "bg_card":      "#1C2128",
    "bg_input":     "#21262D",
    "bg_table_hdr": "#1C2128",
    "bg_table_row": "#161B22",
    "bg_table_alt": "#1A2030",

    # Foreground / text
    "fg_primary":   "#E6EDF3",
    "fg_secondary": "#8B949E",
    "fg_accent":    "#58A6FF",
    "fg_success":   "#3FB950",
    "fg_warning":   "#D29922",
    "fg_danger":    "#F85149",
    "fg_header":    "#79C0FF",

    # Buttons
    "btn_start":    "#238636",
    "btn_start_hv": "#2EA043",
    "btn_stop":     "#DA3633",
    "btn_stop_hv":  "#F85149",
    "btn_browse":   "#1F6FEB",
    "btn_browse_hv":"#388BFD",

    # Borders
    "border":       "#30363D",
    "border_focus": "#58A6FF",

    # Progress
    "prog_fg":      "#1F6FEB",
    "prog_bg":      "#21262D",
}

# ─────────────────────────────────────────────────────────────────────────────
# Fonts
# ─────────────────────────────────────────────────────────────────────────────
FONT_TITLE  = ("JetBrains Mono", 20, "bold")
FONT_LABEL  = ("JetBrains Mono", 12)
FONT_SMALL  = ("JetBrains Mono", 10)
FONT_MONO   = ("JetBrains Mono", 10)
FONT_TABLE  = ("JetBrains Mono", 10)
FONT_BADGE  = ("JetBrains Mono", 10, "bold")
FONT_STAT   = ("JetBrains Mono", 11, "bold")

# Table column definitions: (heading, relative_weight, min_width)
TABLE_COLS = [
    ("File Name",    3, 160),
    ("Type",         1,  60),
    ("Recovery",     1, 120),
    ("Start Offset", 2, 110),
    ("Size",         1,  80),
    ("Condition",    1,  80),
    ("MD5 (8 char)", 2, 100),
    ("Export Path",  4, 220),
]

HEALTH_COLORS = {
    HEALTH_GOOD:      C["fg_success"],
    HEALTH_ATTENTION: C["fg_warning"],
    HEALTH_PROBLEMS:  C["fg_danger"],
}

# "Recovery" column: how each row of the evidence table was obtained.
CONVENTIONAL    = "Conventional"
ML_REBUILT      = "ML-assisted"
ML_FRAGMENT     = "ML fragment"
ML_INCONCLUSIVE = "ML inconclusive"

ML_STATE_TEXT = {
    ml_pipeline.WAITING:        "waiting for data",
    ml_pipeline.LOADING:        "loading the FiFTy model",
    ml_pipeline.CLASSIFYING:    "classifying fragments",
    ml_pipeline.RECONSTRUCTING: "reconstructing files",
    ml_pipeline.COMPLETED:      "completed",
    ml_pipeline.CANCELLED:      "stopped by the user",
    ml_pipeline.UNAVAILABLE:    "not available",
    ml_pipeline.FAILED:         "failed",
}

# How each scan outcome is recorded in the audit log.
SCAN_OUTCOMES = {
    "completed": (audit.SCAN_COMPLETED, audit.SUCCESS,   "The scan completed."),
    "partial":   (audit.SCAN_COMPLETED, audit.WARNING,
                  "The scan completed, but some areas could not be read."),
    "cancelled": (audit.SCAN_CANCELLED, audit.CANCELLED, "The scan was stopped by the user."),
    "failed":    (audit.SCAN_FAILED,    audit.FAILURE,   "The scan failed."),
}


# ══════════════════════════════════════════════════════════════════════════════
# SmartAutopsyApp
# ══════════════════════════════════════════════════════════════════════════════

class SmartAutopsyApp(ctk.CTk):
    """Main application window for Smart Autopsy."""

    # Details of the current or latest scan, for the report.
    _scan_record: Optional[ScanRecord] = None
    _audit:       Optional[AuditLog]   = None
    _diagnosis:   Optional[Diagnosis]  = None
    _closing:     bool = False   # close the window once the scan has stopped

    # Optional ML fragment analysis.  None and False when it is not used.
    _ml:          Optional[ml_pipeline.FragmentAnalysis] = None
    _ml_active:   bool = False   # from the start of a scan to the last ML result
    _ml_var:      Optional[tk.BooleanVar] = None

    def __init__(self) -> None:
        super().__init__()

        # ── Window setup ───────────────────────────────────────────────────
        self.title("Smart Autopsy — Digital Forensics Platform")
        self.geometry("1280x820")
        self.minsize(1100, 700)
        self.configure(fg_color=C["bg_root"])

        # ── State ──────────────────────────────────────────────────────────
        self._scan_thread:   Optional[threading.Thread] = None
        self._carver:        Optional[FileCarver]        = None
        self._is_scanning:   bool = False
        self._bytes_scanned: int  = 0
        self._total_bytes:   int  = 0
        self._carved_count:  int  = 0
        self._session_start: float = 0.0
        self._drives:        List[Dict[str, object]] = []

        # StringVars
        self._target_var:    tk.StringVar = tk.StringVar(value="")
        self._dest_var:      tk.StringVar = tk.StringVar(
            value=default_export_dir()
        )
        self._status_var:    tk.StringVar = tk.StringVar(value="Ready — select a target and destination.")
        self._elapsed_var:   tk.StringVar = tk.StringVar(value="00:00:00")
        self._stats_var:     tk.StringVar = tk.StringVar(value="Files: 0  |  Scanned: 0 B  |  Speed: — B/s")

        # Build UI
        self._build_header()
        self._build_body()
        self._build_footer()

        # Populate drive list
        self._refresh_drives()

        # Audit log: also closes investigations that a crash left open
        self._audit = AuditLog()
        self._audit_warned: Optional[str] = None
        interrupted = self._audit.close_interrupted()
        if interrupted:
            self._status_var.set(
                f"The scan of investigation {interrupted[-1]} was interrupted when the "
                "application stopped unexpectedly. See Audit History."
            )
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Kick off the elapsed-time ticker
        self._tick_timer()

    # ──────────────────────────────────────────────────────────────────────
    # UI construction helpers
    # ──────────────────────────────────────────────────────────────────────

    def _build_header(self) -> None:
        """Top banner: logo, title, root badge."""
        hdr = ctk.CTkFrame(self, fg_color=C["bg_panel"], corner_radius=0, height=64)
        hdr.pack(side="top", fill="x", padx=0, pady=0)
        hdr.pack_propagate(False)

        # Left side: logo image + subtitle
        left = ctk.CTkFrame(hdr, fg_color="transparent")
        left.pack(side="left", padx=20, pady=8)

        # Load logo image (assets/logo.png lives next to the gui/ package)
        _logo_path = os.path.join(os.path.dirname(__file__), "..", "assets", "logo.png")
        _logo_path = os.path.normpath(_logo_path)
        try:
            _pil_img   = Image.open(_logo_path).resize((48, 48), Image.LANCZOS)
            _ctk_img   = ctk.CTkImage(light_image=_pil_img, dark_image=_pil_img, size=(48, 48))
            ctk.CTkLabel(
                left, image=_ctk_img, text="",
            ).pack(side="left", padx=(0, 10))
        except Exception:
            # Fallback to text if image is missing
            ctk.CTkLabel(
                left, text="⬡",
                font=FONT_TITLE, text_color=C["fg_accent"],
            ).pack(side="left", padx=(0, 6))

        ctk.CTkLabel(
            left, text="SMART AUTOPSY",
            font=FONT_TITLE, text_color=C["fg_accent"],
        ).pack(side="left", padx=(0, 14))

        ctk.CTkLabel(
            left, text=f"Digital Forensics Platform  v{__version__}",
            font=FONT_SMALL, text_color=C["fg_secondary"],
        ).pack(side="left")

        # Right side: privilege badge + refresh button
        right = ctk.CTkFrame(hdr, fg_color="transparent")
        right.pack(side="right", padx=20, pady=8)

        # Root privilege badge
        is_root = (os.geteuid() == 0)
        badge_color = C["fg_success"] if is_root else C["fg_danger"]
        badge_text  = "✔  ROOT" if is_root else "✘  NOT ROOT"
        badge_bg    = "#0D2A12" if is_root else "#2A0D0D"

        priv_badge = ctk.CTkFrame(right, fg_color=badge_bg, corner_radius=6)
        priv_badge.pack(side="right", padx=(10, 0))
        ctk.CTkLabel(
            priv_badge, text=badge_text,
            font=FONT_BADGE, text_color=badge_color,
        ).pack(padx=10, pady=4)

        # Refresh drives button
        ctk.CTkButton(
            right, text="⟳  Refresh Drives",
            width=130, height=32, corner_radius=6,
            font=FONT_SMALL,
            fg_color=C["bg_input"], hover_color=C["border"],
            text_color=C["fg_secondary"],
            command=self._refresh_drives,
        ).pack(side="right")

        ctk.CTkButton(
            right, text="Audit History",
            width=120, height=32, corner_radius=6,
            font=FONT_SMALL,
            fg_color=C["bg_input"], hover_color=C["border"],
            text_color=C["fg_secondary"],
            command=self._open_audit_history,
        ).pack(side="right", padx=(0, 8))

    def _build_body(self) -> None:
        """Two-column body: left=controls, right=results table."""
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(side="top", fill="both", expand=True, padx=14, pady=(10, 6))
        body.grid_columnconfigure(0, weight=3, minsize=340)
        body.grid_columnconfigure(1, weight=7, minsize=560)
        body.grid_rowconfigure(0, weight=1)

        self._build_left_panel(body)
        self._build_right_panel(body)

    def _build_left_panel(self, parent: ctk.CTkFrame) -> None:
        """Left column: target, destination, controls, progress."""
        panel = ctk.CTkFrame(parent, fg_color=C["bg_panel"], corner_radius=10)
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        inner = ctk.CTkFrame(panel, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=16, pady=16)

        # ── Section: Target ───────────────────────────────────────────────
        self._section_label(inner, "① TARGET DEVICE / IMAGE")

        self._drive_menu: ctk.CTkOptionMenu = ctk.CTkOptionMenu(
            inner,
            variable=self._target_var,
            values=["— loading —"],
            width=280, height=34, corner_radius=6,
            font=FONT_SMALL, dropdown_font=FONT_MONO,
            fg_color=C["bg_input"], button_color=C["btn_browse"],
            button_hover_color=C["btn_browse_hv"],
            text_color=C["fg_primary"],
            dynamic_resizing=False,
            command=self._on_drive_selected,
        )
        self._drive_menu.pack(fill="x", pady=(4, 4))

        ctk.CTkButton(
            inner, text="Browse Image File (.dd / .img / .raw)",
            height=32, corner_radius=6, font=FONT_SMALL,
            fg_color=C["bg_input"], hover_color=C["border"],
            text_color=C["fg_accent"],
            border_width=1, border_color=C["border"],
            command=self._browse_image,
        ).pack(fill="x", pady=(0, 4))

        # Target info strip
        self._target_info = ctk.CTkLabel(
            inner, text="No target selected",
            font=FONT_SMALL, text_color=C["fg_secondary"],
            anchor="w", justify="left", wraplength=280,
        )
        self._target_info.pack(fill="x", pady=(0, 10))

        # ── Section: Destination ──────────────────────────────────────────
        self._section_label(inner, "② EXPORT DESTINATION")

        dest_row = ctk.CTkFrame(inner, fg_color="transparent")
        dest_row.pack(fill="x", pady=(4, 4))

        self._dest_entry = ctk.CTkEntry(
            dest_row, textvariable=self._dest_var,
            height=34, corner_radius=6, font=FONT_SMALL,
            fg_color=C["bg_input"], border_color=C["border"],
            text_color=C["fg_primary"],
        )
        self._dest_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        ctk.CTkButton(
            dest_row, text="…", width=36, height=34,
            corner_radius=6, font=FONT_LABEL,
            fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
            command=self._browse_dest,
        ).pack(side="left")

        # Destination warning label
        self._dest_warn = ctk.CTkLabel(
            inner, text="",
            font=FONT_SMALL, text_color=C["fg_warning"],
            anchor="w", wraplength=280,
        )
        self._dest_warn.pack(fill="x", pady=(0, 10))

        # ── Section: File type filter ─────────────────────────────────────
        self._section_label(inner, "③ FILE TYPE FILTER")

        filter_grid = ctk.CTkFrame(inner, fg_color="transparent")
        filter_grid.pack(fill="x", pady=(4, 12))

        self._type_vars: Dict[str, tk.BooleanVar] = {}
        types = ["JPEG", "PDF", "PNG", "ZIP", "MP3", "GIF", "DOCX"]
        for idx, ftype in enumerate(types):
            var = tk.BooleanVar(value=True)
            self._type_vars[ftype] = var
            cb = ctk.CTkCheckBox(
                filter_grid, text=ftype, variable=var,
                font=FONT_SMALL, text_color=C["fg_primary"],
                fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
                border_color=C["border"], width=16, height=16,
            )
            cb.grid(row=idx // 4, column=idx % 4, sticky="w", padx=4, pady=2)

        # ── Section: Controls ─────────────────────────────────────────────
        self._section_label(inner, "④ SCAN CONTROLS")

        btn_row = ctk.CTkFrame(inner, fg_color="transparent")
        btn_row.pack(fill="x", pady=(4, 8))

        self._btn_start = ctk.CTkButton(
            btn_row, text="▶  Start Forensic Scan",
            height=40, corner_radius=8, font=FONT_LABEL,
            fg_color=C["btn_start"], hover_color=C["btn_start_hv"],
            command=self._start_scan,
        )
        self._btn_start.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self._btn_stop = ctk.CTkButton(
            btn_row, text="■  Stop",
            height=40, width=80, corner_radius=8, font=FONT_LABEL,
            fg_color=C["btn_stop"], hover_color=C["btn_stop_hv"],
            state="disabled",
            command=self._stop_scan,
        )
        self._btn_stop.pack(side="left")

        # ── Progress bar ──────────────────────────────────────────────────
        self._progress = ctk.CTkProgressBar(
            inner, height=10, corner_radius=5,
            fg_color=C["prog_bg"], progress_color=C["prog_fg"],
        )
        self._progress.set(0)
        self._progress.pack(fill="x", pady=(0, 6))

        # Status label
        self._status_label = ctk.CTkLabel(
            inner, textvariable=self._status_var,
            font=FONT_SMALL, text_color=C["fg_secondary"],
            anchor="w", wraplength=290, justify="left",
        )
        self._status_label.pack(fill="x")

        # ── Stats strip ───────────────────────────────────────────────────
        ctk.CTkFrame(inner, fg_color=C["border"], height=1).pack(fill="x", pady=10)

        ctk.CTkLabel(
            inner, textvariable=self._stats_var,
            font=FONT_SMALL, text_color=C["fg_accent"],
            anchor="w",
        ).pack(fill="x")

    def _build_right_panel(self, parent: ctk.CTkFrame) -> None:
        """Right column: recovered files table."""
        panel = ctk.CTkFrame(parent, fg_color=C["bg_panel"], corner_radius=10)
        panel.grid(row=0, column=1, sticky="nsew")

        # Panel header
        phdr = ctk.CTkFrame(panel, fg_color=C["bg_card"], corner_radius=0, height=42)
        phdr.pack(fill="x")
        phdr.pack_propagate(False)

        ctk.CTkLabel(
            phdr, text="  📂  RECOVERED FILES",
            font=FONT_LABEL, text_color=C["fg_header"],
            anchor="w",
        ).pack(side="left", padx=14, pady=0, fill="y")

        self._table_count_label = ctk.CTkLabel(
            phdr, text="0 files recovered",
            font=FONT_SMALL, text_color=C["fg_secondary"],
        )
        self._table_count_label.pack(side="right", padx=14)

        self._btn_report = ctk.CTkButton(
            phdr, text="Generate Report",
            width=130, height=28, corner_radius=6, font=FONT_SMALL,
            fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
            state="disabled",   # until a scan has ended
            command=self._open_report_dialog,
        )
        self._btn_report.pack(side="right")

        # Diagnostic summary, filled in when a scan ends
        health = ctk.CTkFrame(panel, fg_color=C["bg_card"], corner_radius=0, height=42)
        health.pack(fill="x")
        health.pack_propagate(False)
        self._btn_diagnosis = ctk.CTkButton(
            health, text="View Details",
            width=110, height=28, corner_radius=6, font=FONT_SMALL,
            fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
            state="disabled",
            command=self._open_diagnosis,
        )
        self._btn_diagnosis.pack(side="right", padx=14)
        self._health_label = ctk.CTkLabel(
            health, text="Scan health: available after a scan",
            font=FONT_SMALL, text_color=C["fg_secondary"], anchor="w",
        )
        self._health_label.pack(side="left", fill="x", expand=True, padx=14)

        self._build_ml_strip(panel)

        # ttk.Treeview inside a CTkScrollableFrame wrapper frame
        tree_outer = ctk.CTkFrame(panel, fg_color=C["bg_card"], corner_radius=0)
        tree_outer.pack(fill="both", expand=True, padx=0, pady=0)

        # Use a tk.Frame to host the Treeview so we can apply standard scrollbars
        tv_host = tk.Frame(tree_outer, bg=C["bg_card"])
        tv_host.pack(fill="both", expand=True, padx=6, pady=6)

        # Style the Treeview
        style = tk.ttk.Style(self)
        style.theme_use("clam")
        style.configure("SA.Treeview",
            background=C["bg_table_row"],
            foreground=C["fg_primary"],
            fieldbackground=C["bg_table_row"],
            rowheight=24,
            font=FONT_TABLE,
            borderwidth=0,
        )
        style.configure("SA.Treeview.Heading",
            background=C["bg_table_hdr"],
            foreground=C["fg_header"],
            font=("JetBrains Mono", 10, "bold"),
            relief="flat",
            borderwidth=0,
        )
        style.map("SA.Treeview",
            background=[("selected", C["btn_browse"])],
            foreground=[("selected", C["fg_primary"])],
        )
        style.map("SA.Treeview.Heading",
            background=[("active", C["bg_input"])],
        )

        col_ids = [f"c{i}" for i in range(len(TABLE_COLS))]
        self._tree = tk.ttk.Treeview(
            tv_host,
            columns=col_ids,
            show="headings",
            style="SA.Treeview",
            selectmode="browse",
        )

        for i, (heading, weight, minw) in enumerate(TABLE_COLS):
            self._tree.heading(col_ids[i], text=heading)
            self._tree.column(col_ids[i], minwidth=minw, stretch=True, anchor="w")

        vsb = tk.ttk.Scrollbar(tv_host, orient="vertical",   command=self._tree.yview)
        hsb = tk.ttk.Scrollbar(tv_host, orient="horizontal", command=self._tree.xview)
        self._tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self._tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tv_host.grid_rowconfigure(0, weight=1)
        tv_host.grid_columnconfigure(0, weight=1)

        # Alternating row tags
        self._tree.tag_configure("odd",  background=C["bg_table_row"])
        self._tree.tag_configure("even", background=C["bg_table_alt"])

        for tag, color in ((ML_REBUILT, "fg_success"), (ML_FRAGMENT, "fg_secondary"),
                           (ML_INCONCLUSIVE, "fg_warning")):
            self._tree.tag_configure(tag, foreground=C[color])

    def _build_ml_strip(self, panel: ctk.CTkFrame) -> None:
        """Option, status and progress of the ML fragment analysis."""
        strip = ctk.CTkFrame(panel, fg_color=C["bg_card"], corner_radius=0)
        strip.pack(fill="x")
        row = ctk.CTkFrame(strip, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=(2, 2))

        self._ml_var = tk.BooleanVar(self, value=False)
        self._ml_check = ctk.CTkCheckBox(
            row, text="ML fragment analysis", variable=self._ml_var,
            font=FONT_SMALL, text_color=C["fg_primary"],
            fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
            border_color=C["border"], width=16, height=16,
            command=self._on_ml_toggled,
        )
        self._ml_check.pack(side="left")
        self._ml_model_var = tk.StringVar(self, value=MODELS[DEFAULT_MODEL].title)
        self._ml_menu = ctk.CTkOptionMenu(
            row, variable=self._ml_model_var,
            values=[spec.title for spec in MODELS.values()],
            width=190, height=26, corner_radius=6, font=FONT_SMALL, dropdown_font=FONT_MONO,
            fg_color=C["bg_input"], button_color=C["btn_browse"],
            button_hover_color=C["btn_browse_hv"], text_color=C["fg_primary"],
        )
        self._ml_menu.pack(side="left", padx=10)
        self._btn_ml = ctk.CTkButton(
            row, text="ML Results", width=110, height=28, corner_radius=6, font=FONT_SMALL,
            fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
            state="disabled", command=self._open_ml_results,
        )
        self._btn_ml.pack(side="right")
        self._ml_progress = ctk.CTkProgressBar(
            row, width=140, height=8, corner_radius=4,
            fg_color=C["prog_bg"], progress_color=C["fg_success"],
        )
        self._ml_progress.set(0)
        self._ml_progress.pack(side="right", padx=10)

        self._ml_label = ctk.CTkLabel(
            strip, text="ML analysis: off", font=FONT_SMALL,
            text_color=C["fg_secondary"], anchor="w", justify="left", wraplength=780,
        )
        self._ml_label.pack(fill="x", padx=14, pady=(0, 4))

    def _build_footer(self) -> None:
        """Bottom status bar: elapsed time."""
        footer = ctk.CTkFrame(self, fg_color=C["bg_panel"], corner_radius=0, height=32)
        footer.pack(side="bottom", fill="x")
        footer.pack_propagate(False)

        ctk.CTkLabel(
            footer, text="Smart Autopsy  |  Module 2: File Carver Engine",
            font=FONT_SMALL, text_color=C["fg_secondary"],
        ).pack(side="left", padx=16, pady=0)

        ctk.CTkLabel(
            footer, textvariable=self._elapsed_var,
            font=FONT_STAT, text_color=C["fg_accent"],
        ).pack(side="right", padx=16)

        ctk.CTkLabel(
            footer, text="⏱ Elapsed: ",
            font=FONT_SMALL, text_color=C["fg_secondary"],
        ).pack(side="right")

    # ──────────────────────────────────────────────────────────────────────
    # Helper: section label
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def _section_label(parent: ctk.CTkFrame, text: str) -> None:
        ctk.CTkLabel(
            parent, text=text,
            font=FONT_BADGE, text_color=C["fg_secondary"],
            anchor="w",
        ).pack(fill="x", pady=(10, 2))

    # ──────────────────────────────────────────────────────────────────────
    # Drive discovery & target selection
    # ──────────────────────────────────────────────────────────────────────

    def _refresh_drives(self) -> None:
        """Re-run lsblk and repopulate the drive dropdown."""
        try:
            self._drives = list_physical_drives()
        except Exception as exc:  # noqa: BLE001
            self._drives = []
            self._status_var.set(f"Drive discovery failed: {exc}")

        labels = []
        for d in self._drives:
            label = (
                f"{d['path']}  {d['human_size']}  "
                f"{d['vendor']} {d['model']}  {d['type']}"
            )
            if d.get("is_usb"):
                label += "  USB"
            if not d.get("mount_status_known"):
                label += "  [mount status unknown]"
            elif d.get("mounted"):
                label += "  [mounted]"
            else:
                label += "  [unmounted]"
            labels.append(label)

        if not labels:
            labels = ["No block devices found"]

        self._drive_menu.configure(values=labels)
        self._drive_menu.set(labels[0])
        self._on_drive_selected(labels[0])

    def _on_drive_selected(self, choice: str) -> None:
        """Update target info strip when a drive is chosen from the dropdown."""
        # Find the matching drive record
        path = choice.split("  ")[0].strip() if choice else ""
        match = next((d for d in self._drives if d["path"] == path), None)

        if match:
            path = str(match["path"])
            self._target_var.set(path)
            mounts = tuple(match.get("physical_mountpoints", ()))
            if not match.get("mount_status_known"):
                mount_status = "UNKNOWN (scan disabled)"
            elif mounts:
                mount_status = "mounted: " + ", ".join(mounts)
            else:
                mount_status = "unmounted"
            vendor_model = " ".join(
                part for part in (str(match.get("vendor") or ""), str(match.get("model") or ""))
                if part
            ) or "not reported"
            transport = str(match.get("transport") or "not reported").upper()
            if not match.get("system_status_known"):
                system_status = "unknown (scan disabled)"
            else:
                system_status = "YES — running system disk" if match.get("is_system") else "no"
            info = (
                f"Path: {path}  |  Physical disk: {match.get('physical_path') or 'unknown'}\n"
                f"Size: {match['human_size']} ({match['size_bytes']} B)\n"
                f"Type: {str(match['type']).upper()}  |  Transport: {transport}\n"
                f"Mount status: {mount_status}\n"
                f"Vendor / model: {vendor_model}\n"
                f"Running system disk: {system_status}"
            )
            self._target_info.configure(text=info, text_color=C["fg_primary"])
            self._check_dest_safety()
        else:
            self._target_info.configure(text="No target selected", text_color=C["fg_secondary"])

    def _browse_image(self) -> None:
        """Open a file dialog to select a disk image."""
        path = filedialog.askopenfilename(
            title="Select Forensic Disk Image",
            filetypes=[
                ("Disk Images", "*.dd *.img *.raw *.iso *.bin"),
                ("All Files",   "*.*"),
            ],
        )
        if path:
            self._target_var.set(path)
            size = os.path.getsize(path)
            size_h = self._human(size)
            self._target_info.configure(
                text=f"Image: {os.path.basename(path)}\nSize: {size_h} ({size:,} B)\nPath: {path}",
                text_color=C["fg_primary"],
            )
            self._check_dest_safety()

    # ──────────────────────────────────────────────────────────────────────
    # Destination picker & safety validation
    # ──────────────────────────────────────────────────────────────────────

    def _browse_dest(self) -> None:
        path = filedialog.askdirectory(
            title="Select Export Destination Directory",
            initialdir=self._dest_var.get(),
        )
        if path:
            self._dest_var.set(path)
            self._check_dest_safety()

    def _check_dest_safety(self) -> bool:
        """Validate source/output separation without creating destination files."""
        target = self._target_var.get()
        dest   = self._dest_var.get()

        if not target or not dest:
            self._dest_warn.configure(text="")
            return True

        try:
            assessment = assess_source_output(target, dest)
        except (OSError, SafetyCheckError) as exc:
            self._dest_warn.configure(text=f"⚠ Unsafe destination: {exc}", text_color=C["fg_danger"])
            return False
        self._dest_warn.configure(
            text="✔ Separate storage verified.", text_color=C["fg_success"]
        )
        return bool(assessment.summary)

    # ──────────────────────────────────────────────────────────────────────
    # Scan lifecycle
    # ──────────────────────────────────────────────────────────────────────

    def _start_scan(self) -> None:
        """Validate inputs and launch the carve thread."""
        target = self._target_var.get()
        dest   = self._dest_var.get()

        # Input validation
        if not target or not os.path.exists(target):
            if os.path.isabs(target):
                investigation = self._begin_investigation(target, None)
                self._refuse_scan(investigation, "The selected source no longer exists.")
            messagebox.showerror(
                "Invalid Target",
                f"Target path does not exist:\n{target}\n\n"
                "Select a block device from the dropdown or browse for a disk image.",
            )
            return

        if not dest:
            messagebox.showerror("Missing Destination", "Please choose an export directory.")
            return

        signatures = self._selected_signatures()
        if not signatures:
            messagebox.showerror(
                "No File Types Selected", "Select at least one file type to recover."
            )
            return

        # Every scan attempt from here on is one investigation in the audit log.
        device_info: Optional[Dict[str, object]] = None
        if is_block_device_path(target):
            listed = next((d for d in self._drives if d["path"] == target), None)
            investigation = self._begin_investigation(target, listed or {})
            try:
                device_info = validate_physical_source(target)
                self._log_event(
                    investigation, audit.SAFETY_CHECK, audit.SUCCESS,
                    "Source device verified: unmounted and not the running system disk.",
                    check="source_device", path=target, **self._device_details(device_info),
                )
            except SafetyCheckError as exc:
                self._refuse_scan(investigation, str(exc), check="source_device", path=target)
                messagebox.showerror("Unsafe Physical Source", str(exc))
                return
        else:
            investigation = self._begin_investigation(target, None)
            try:
                is_ewf = is_ewf_image(target)
            except OSError as exc:
                self._refuse_scan(investigation, f"The image could not be read: {exc}")
                messagebox.showerror("Cannot Read Image", str(exc))
                return
            if is_ewf:
                self._refuse_scan(investigation, "EnCase (E01) images are not supported.")
                messagebox.showerror(
                    "Unsupported Image Format",
                    "This is an EnCase (E01) image. Its contents are compressed, so "
                    "it cannot be scanned directly.\n\nConvert it to a raw image "
                    "first, for example with:\n    ewfexport -t output -f raw image.E01",
                )
                return

        storage = {"check": "storage_separation", "source": target, "destination": dest}
        if not self._check_dest_safety():
            self._refuse_scan(investigation, self._dest_warn.cget("text"), **storage)
            messagebox.showerror(
                "Safety Violation",
                self._dest_warn.cget("text"),
            )
            return

        try:
            preflight = assess_source_output(target, dest)
        except (OSError, SafetyCheckError) as exc:
            self._refuse_scan(investigation, str(exc), **storage)
            messagebox.showerror("Safety Check Failed", str(exc))
            return
        self._log_event(
            investigation, audit.SAFETY_CHECK, audit.SUCCESS,
            "The source and the export folder are on separate storage.", **storage,
        )
        if device_info is not None:
            confirmed = self._confirm_physical_device(device_info, preflight.summary)
        else:
            confirmed = messagebox.askokcancel("Storage Safety Preflight", preflight.summary)
        if not confirmed:
            self._log_event(investigation, audit.SCAN_CANCELLED, audit.CANCELLED,
                            "The user declined the confirmation, so no scan was started.")
            self._log_event(investigation, audit.INVESTIGATION_ENDED, audit.CANCELLED,
                            "Investigation ended without a scan.")
            return

        # Check root for block devices
        if device_info is not None and os.geteuid() != 0:
            self._refuse_scan(investigation, "Reading a physical device needs root privileges.",
                              check="privileges")
            messagebox.showerror(
                "Insufficient Privileges",
                "Reading a raw block device requires root privileges.\n\n"
                "Close Smart Autopsy and start it again as administrator (root).",
            )
            return

        # The previous scan's investigation stays open for reports until now.
        self._end_investigation()

        # Prepare UI
        self._is_scanning   = True
        self._carved_count  = 0
        self._bytes_scanned = 0
        self._total_bytes   = 0
        self._session_start = time.monotonic()
        self._scan_record   = ScanRecord(
            source_path=target,
            device=device_info,
            output_dir=dest,
            file_types=tuple(ext.upper() for ext, _ in signatures),
            started_at=datetime.now().astimezone(),
            investigation_id=investigation,
        )
        self._diagnosis     = None
        self._health_label.configure(
            text="Scan health: available after the scan", text_color=C["fg_secondary"])
        self._btn_diagnosis.configure(state="disabled")
        self._btn_report.configure(state="disabled")
        self._progress.set(0)
        self._status_var.set("Initialising scanner…")

        self._btn_start.configure(state="disabled")
        self._btn_stop.configure(state="normal")
        self._tree.delete(*self._tree.get_children())
        self._table_count_label.configure(text="0 files recovered")

        self._carver = FileCarver(signatures=signatures)

        self._log_event(
            investigation, audit.SCAN_STARTED, audit.SUCCESS, f"Scan of {target} started.",
            path=target, output_directory=dest,
            file_types=list(self._scan_record.file_types),
        )
        self._start_ml(investigation, target, dest, device_info)

        # Launch background thread
        self._scan_thread = threading.Thread(
            target=self._scan_worker,
            args=(target, dest, device_info, device_info is not None),
            daemon=True,
        )
        self._scan_thread.start()

    # ──────────────────────────────────────────────────────────────────────
    # ML fragment analysis (optional)
    # ──────────────────────────────────────────────────────────────────────

    def _start_ml(
        self, investigation: Optional[str], target: str, dest: str,
        device: Optional[Dict[str, object]],
    ) -> None:
        """Start the fragment analysis of a new scan, if it is switched on."""
        self._ml, self._ml_active = None, False
        if self._ml_var is None:
            return
        enabled = self._ml_var.get()
        model = next((spec for spec in MODELS.values()
                      if enabled and spec.title == self._ml_model_var.get()), None)
        self._log_event(
            investigation, audit.ML_STATUS, audit.SUCCESS,
            "ML fragment analysis is enabled for this scan." if enabled
            else "ML fragment analysis is disabled for this scan.",
            enabled=enabled, model=model.filename if model else None,
        )
        self._btn_ml.configure(state="disabled")
        self._ml_progress.set(0)
        self._on_ml_toggled()
        if model is None:
            return
        self._ml_check.configure(state="disabled")
        self._ml_menu.configure(state="disabled")

        def on_finished(summary: Dict[str, Any]) -> None:
            try:
                self.after(0, self._on_ml_finished, summary)
            except (RuntimeError, tk.TclError):
                log.debug("The window was closed before the ML analysis ended.")

        self._ml = ml_pipeline.FragmentAnalysis(
            target, dest, self._scan_record.file_types, investigation, device, model.key,
            on_event=lambda event, result, description, **details: self._log_event(
                investigation, event, result, description, **details),
            on_finished=on_finished,
        )
        self._ml_active = True
        self._ml.start()
        self._poll_ml()

    def _on_ml_toggled(self) -> None:
        self._ml_label.configure(
            text="ML analysis: on for the next scan. It continues after the scan and can take "
                 "much longer than the scan itself." if self._ml_var.get() else "ML analysis: off",
            text_color=C["fg_secondary"])

    def _poll_ml(self) -> None:
        """Show the analysis progress until it ends.  Runs on the main thread."""
        if not self._ml_active or self._ml is None:
            return
        now = self._ml.progress()
        text = f"ML analysis: {ML_STATE_TEXT[now['state']]}"
        done, total = 0, 0
        if now["state"] == ml_pipeline.CLASSIFYING:
            done, total = now["blocks_analyzed"], now["blocks_stored"]
            text += (f"  |  {done:,} of {total:,} fragments"
                     + ("" if now["scan_finished"] else " read so far")
                     + f"  |  {now['candidates']:,} candidate(s)")
        elif now["state"] == ml_pipeline.RECONSTRUCTING:
            done, total = now["attempts"], now["attempts_total"] or 0
            text += (f"  |  {done:,}" + (f" of {total:,}" if total else "") + " attempt(s)"
                     f"  |  {now['validated']:,} validated  |  "
                     f"{now['inconclusive']:,} inconclusive")
        elif now["message"]:
            text += f"  |  {now['message']}"
        self._ml_progress.set(min(done / total, 1.0) if total else 0)
        self._ml_label.configure(text=text)
        self.after(300, self._poll_ml)

    def _on_ml_finished(self, summary: Dict[str, Any]) -> None:
        """Runs on the main thread after the last ML result."""
        self._ml_active = False
        if self._is_scanning:      # cannot happen: the analysis waits for the scan
            return
        if self._scan_record is not None:
            self._scan_record = replace(self._scan_record, ml=summary)
            self._diagnosis = diagnose(self._scan_record)
        if self._closing:
            self._on_close()
            return
        self._btn_start.configure(state="normal")
        self._btn_stop.configure(state="disabled")
        self._ml_check.configure(state="normal")
        self._ml_menu.configure(state="normal")
        self._btn_ml.configure(state="normal")
        if self._scan_record is not None:
            self._show_health()

        rebuilt = summary["reconstruction"]
        completed = summary["status"] == ml_pipeline.COMPLETED
        if completed:
            self._ml_progress.set(1.0)
        text = f"ML analysis: {ML_STATE_TEXT[summary['status']]}"
        if completed:
            text += (f"  |  {summary['coverage']['blocks_analyzed']:,} fragments classified  |  "
                     f"{rebuilt['validated']:,} validated  |  "
                     f"{rebuilt['inconclusive']:,} inconclusive")
            if not rebuilt["attempts"]:
                text += "  |  No fragmented PNG, ZIP or DOCX found (see ML Results)"
        else:
            text += f"  |  {summary['message']}"
        self._ml_label.configure(
            text=text, text_color=C["fg_success"] if completed else C["fg_warning"])
        self._status_var.set(self._status_var.get().split("  ML analysis")[0])
        self._add_ml_rows(summary)
        files = len(self._scan_record.files) if self._scan_record is not None else 0
        self._table_count_label.configure(
            text=f"{files} files recovered  |  {rebuilt['validated']} ML-assisted")

    def _add_ml_rows(self, summary: Dict[str, Any]) -> None:
        """List the ML results below the conventionally recovered files."""
        def add(kind: str, name: str, file_type: str, offset: Optional[int], size: str,
                condition: str, md5: str = "—", note: str = "—") -> None:
            self._tree.insert("", "end", tags=(kind,), values=(
                name, file_type, kind, "—" if offset is None else f"0x{offset:08X}",
                size, condition, md5, note))

        for item in summary["reconstructed_files"]:
            add(ML_REBUILT, item["filename"], item["file_type"],
                item["fragments"][0]["disk_offset"], self._human(item["size_bytes"]),
                f"Validated, {item['fragment_count']} pieces", item["md5"][:8] + "…",
                item["location"])
        for item in summary["inconclusive_attempts"]:
            add(ML_INCONCLUSIVE, "(not reconstructed)", item["file_type"],
                item["start_offset"], "—", "Inconclusive", note=item["reason"])
        block = summary["coverage"]["block_size"]
        for item in summary["classification"]["candidate_runs"]:
            add(ML_FRAGMENT, f"(fragment, {item['blocks']} block(s))", item["type"],
                item["offset"], self._human(item["blocks"] * block), "Awaiting reconstruction",
                note=f"Mean classification score {item['mean_score']}")

    def _open_ml_results(self) -> None:
        if self._scan_record is not None and self._scan_record.ml is not None:
            MLResultsDialog(self, self._scan_record.ml)

    # ──────────────────────────────────────────────────────────────────────
    # Audit log
    # ──────────────────────────────────────────────────────────────────────

    def _log_event(
        self, investigation: Optional[str], event: str, result: str,
        description: str, **details: object,
    ) -> None:
        """Record one audit event.  Safe to call from the scan thread."""
        if self._audit is not None and investigation:
            self._audit.record(investigation, event, result, description, **details)

    @staticmethod
    def _device_details(device: Dict[str, object]) -> Dict[str, object]:
        return {key: device.get(key) for key in (
            "size_bytes", "type", "transport", "vendor", "model", "serial",
            "physical_path", "major_minor", "readonly", "mounted", "is_system",
        )}

    def _begin_investigation(
        self, target: str, device: Optional[Dict[str, object]]
    ) -> Optional[str]:
        """Open an investigation for a scan attempt.  *device* is None for images."""
        if self._audit is None:
            return None
        investigation = self._audit.begin("Investigation started.")
        details: Dict[str, object] = {"path": target, "kind": "disk_image"}
        if device is not None:
            details = {"path": target, "kind": "physical_device", **self._device_details(device)}
        else:
            try:
                details["size_bytes"] = os.path.getsize(target)
            except OSError:
                pass
        self._log_event(investigation, audit.SOURCE_SELECTED, audit.SUCCESS,
                        f"Source selected: {target}", **details)
        return investigation

    def _refuse_scan(
        self, investigation: Optional[str], reason: str, **details: object
    ) -> None:
        """Record that a check failed and the scan was not started."""
        self._log_event(investigation, audit.SAFETY_CHECK, audit.FAILURE, reason, **details)
        self._log_event(investigation, audit.INVESTIGATION_ENDED, audit.FAILURE,
                        "Investigation ended: the scan was refused before it started.")

    def _end_investigation(self) -> None:
        """Close the investigation of the latest scan, if there is one."""
        record = self._scan_record
        if record is not None:
            _, result, _ = SCAN_OUTCOMES.get(record.status or "", (None, audit.WARNING, None))
            self._log_event(record.investigation_id, audit.INVESTIGATION_ENDED, result,
                            "Investigation ended.", scan_status=record.status)
            self._scan_record = None

    def _on_file_saved(self, item: CarvedFile) -> None:
        """Called from the scan thread for each recovered file."""
        investigation = self._scan_record.investigation_id if self._scan_record else None
        self._log_event(
            investigation, audit.FILE_RECOVERED,
            audit.SUCCESS if item.intact else audit.WARNING,
            f"Recovered {item.name}" + ("" if item.intact else " (damaged or incomplete)"),
            filename=item.name, file_type=item.file_type, size_bytes=item.size_bytes,
            disk_offset=item.offset_hex, location=item.export_path,
        )
        self._log_event(
            investigation, audit.HASHES_CALCULATED, audit.SUCCESS,
            f"MD5 and SHA-256 calculated for {item.name}",
            filename=item.name, md5=item.md5, sha256=item.sha256,
        )

    def _log_scan_result(self, record: ScanRecord, diagnosis: Diagnosis) -> None:
        """Record how a scan ended, what was exported and the diagnosis."""
        investigation = record.investigation_id
        if record.unreadable_ranges:
            self._log_event(
                investigation, audit.READ_ERRORS, audit.WARNING,
                f"{len(record.unreadable_ranges)} area(s) of the source could not be read.",
                region_count=len(record.unreadable_ranges),
                total_bytes=sum(item.length for item in record.unreadable_ranges),
                first_regions=[
                    {"offset": item.offset, "length": item.length, "error": item.error}
                    for item in record.unreadable_ranges[:10]
                ],
            )
        event, result, description = SCAN_OUTCOMES[record.status]
        self._log_event(
            investigation, event, result,
            f"{description} {record.error}" if record.error else description,
            bytes_scanned=record.bytes_scanned, source_size=record.source_size,
            duration_seconds=round(record.duration_seconds, 3),
            files_recovered=len(record.files),
        )
        if record.files or record.write_errors:
            self._log_event(
                investigation, audit.FILES_EXPORTED,
                audit.FAILURE if record.write_errors else audit.SUCCESS,
                f"{len(record.files)} file(s) exported"
                + (f"; {len(record.write_errors)} could not be saved."
                   if record.write_errors else "."),
                output_directory=record.output_dir, exported=len(record.files),
                failed=len(record.write_errors), first_errors=list(record.write_errors[:10]),
            )
        self._log_event(
            investigation, audit.DIAGNOSTICS_RUN,
            audit.SUCCESS if diagnosis.health == HEALTH_GOOD else audit.WARNING,
            f"Scan health: {diagnosis.health}. {diagnosis.summary}",
            findings=[f"{item.severity}: {item.title} ({item.certainty})"
                      for item in diagnosis.findings],
        )

    def _on_close(self) -> None:
        """Close the window, first letting a running scan stop cleanly."""
        if self._is_scanning and not self._closing:
            self._closing = True
            self._stop_scan()
            self._status_var.set(
                "Stopping the scan before closing… Close again to quit immediately.")
            return
        if self._ml_active and self._ml is not None:
            self._ml.cancel()
            if not self._closing:
                self._closing = True
                self._status_var.set(
                    "Stopping the ML analysis before closing… Close again to quit immediately.")
                return
            self._ml.join(3)       # gives it the chance to delete its workspace
        if self._is_scanning and self._scan_record is not None:
            self._log_event(
                self._scan_record.investigation_id, audit.SCAN_CANCELLED, audit.CANCELLED,
                "The application was closed before the scan had stopped.")
            self._scan_record = replace(self._scan_record, status="cancelled")
        self._end_investigation()
        self.destroy()

    def _open_audit_history(self) -> None:
        if self._audit is not None:
            AuditHistoryDialog(
                self, self._audit,
                self._scan_record.investigation_id if self._scan_record else None)

    def _open_diagnosis(self) -> None:
        if self._diagnosis is not None:
            DiagnosticsDialog(self, self._diagnosis)

    def _selected_signatures(self) -> list:
        """Return the signature entries for the ticked file types."""
        active = {name.lower() for name, var in self._type_vars.items() if var.get()}
        if "jpeg" in active:
            active.add("jpg")
        return [(ext, variants) for ext, variants in _SIGNATURES if ext in active]

    def _stop_scan(self) -> None:
        """Signal the carver to stop after the current chunk."""
        if self._carver:
            self._carver.stop_flag = True
        if self._ml_active and self._ml is not None:
            self._ml.cancel()
        self._status_var.set("Stop requested — finishing current block…")
        self._btn_stop.configure(state="disabled")

    @staticmethod
    def _confirm_physical_device(
        device: Dict[str, object], storage_summary: str
    ) -> bool:
        """Ask the operator to verify the exact physical source before scanning."""
        vendor_model = " ".join(
            str(part) for part in (device.get("vendor"), device.get("model")) if part
        ) or "not reported"
        transport = str(device.get("transport") or "unknown").upper()
        body = (
            f"Source device: {device.get('path')}\n"
            f"Capacity: {device.get('human_size')} ({device.get('size_bytes')} bytes)\n"
            f"Device type: {str(device.get('type') or 'unknown').upper()} / {transport}\n"
            f"Vendor / model: {vendor_model}\n"
            "Mount status: unmounted\n\n"
            "The source will be opened read-only by the operating system. This is "
            "software read-only access and does not provide hardware-level write protection. "
            "Use a hardware write blocker when hardware-level protection is required.\n\n"
            + storage_summary
        )
        return messagebox.askokcancel("Confirm Physical Source Device", body)

    def _scan_worker(
        self,
        target: str,
        dest: str,
        expected_device: Optional[Dict[str, object]] = None,
        expected_source_is_block_device: Optional[bool] = None,
    ) -> None:
        """Background thread: runs carve_stream and posts results to the UI."""
        saved: List[CarvedFile] = []   # kept in case of an unexpected error
        ml = self._ml if self._ml_active else None

        def on_file(item: CarvedFile) -> None:
            saved.append(item)
            self._on_file_saved(item)
            if ml is not None:
                ml.file_recovered(item)

        try:
            scanner = (DriveScanner if ml is None else ml.scanner)(
                target_path=target,
                chunk_size=65536,
                expected_device=expected_device,
                expected_source_is_block_device=expected_source_is_block_device,
            )
            self._total_bytes = scanner.get_total_size()

            results = self._carver.carve_stream(  # type: ignore[union-attr]
                scanner=scanner,
                output_dir=dest,
                progress_callback=self._on_progress,
                file_callback=on_file,
            )

            if self._carver.last_scan_cancelled:  # type: ignore[union-attr]
                status = "cancelled"
            elif scanner.unreadable_ranges:
                status = "partial"
            else:
                status = "completed"
            self.after(
                0, self._on_scan_complete, results, None, status,
                tuple(scanner.unreadable_ranges),
            )

        except CarveScanFailure as exc:
            self.after(
                0, self._on_scan_complete, list(exc.recovered_files), str(exc),
                "failed", exc.unreadable_ranges,
            )

        except SafetyViolationError as exc:
            self.after(0, self._on_scan_complete, saved, str(exc), "failed")
        except PermissionError:
            self.after(0, self._on_scan_complete, saved,
                "Permission denied.  Restart as administrator (root).", "failed")
        except Exception as exc:  # noqa: BLE001
            self.after(0, self._on_scan_complete, saved, f"Unexpected error: {exc}", "failed")
        finally:
            if ml is not None:
                ml.scan_finished(cancelled=self._carver.last_scan_cancelled)  # type: ignore[union-attr]

    def _on_progress(self, bytes_scanned: int, total_bytes: int, carved_count: int) -> None:
        """Called from the scan thread — marshals UI update to main thread."""
        self._bytes_scanned = bytes_scanned
        self._carved_count  = carved_count
        self.after(0, self._update_progress_ui, bytes_scanned, total_bytes, carved_count)

    def _update_progress_ui(self, bytes_scanned: int, total_bytes: int, carved_count: int) -> None:
        """Runs on the main thread to update progress widgets."""
        if total_bytes > 0:
            pct = min(bytes_scanned / total_bytes, 1.0)
            self._progress.set(pct)
            pct_str = f"{pct * 100:.1f}%"
        else:
            # Unknown size — pulse between 0 and 1 using mod
            pulse = (bytes_scanned // (1024 * 1024)) % 100 / 100.0
            self._progress.set(pulse)
            pct_str = "?%"

        elapsed = time.monotonic() - self._session_start if self._session_start else 0
        speed   = bytes_scanned / elapsed if elapsed > 0 else 0

        self._status_var.set(
            f"Scanning sector 0x{bytes_scanned:08X}  ({pct_str})  —  "
            f"{carved_count} file(s) carved"
        )
        self._stats_var.set(
            f"Files: {carved_count}  |  "
            f"Scanned: {self._human(bytes_scanned)}  |  "
            f"Speed: {self._human(int(speed))}/s"
        )

    def _on_scan_complete(
        self,
        results: List[CarvedFile],
        error: Optional[str],
        scan_status: str = "completed",
        unreadable_ranges: Tuple[UnreadableRange, ...] = (),
    ) -> None:
        """Runs on the main thread when the scan thread exits."""
        self._is_scanning = False
        # A running ML analysis belongs to this scan, so it ends before the next one.
        self._btn_start.configure(state="disabled" if self._ml_active else "normal")
        self._btn_stop.configure(
            state="normal" if self._ml_active and scan_status != "cancelled" else "disabled")
        if self._scan_record is not None:
            carver = self._carver
            self._scan_record = replace(
                self._scan_record,
                finished_at=datetime.now().astimezone(),
                duration_seconds=time.monotonic() - self._session_start,
                status=scan_status,
                source_size=self._total_bytes if self._total_bytes > 0 else None,
                # A failed scan may end before its first progress update.
                bytes_scanned=(
                    None if scan_status == "failed" and not self._bytes_scanned
                    else self._bytes_scanned
                ),
                error=error,
                unreadable_ranges=tuple(unreadable_ranges),
                files=tuple(results),
                write_errors=tuple(carver.write_errors) if carver else (),
                skipped_small=carver.skipped_small if carver else None,
                skipped_incomplete=carver.skipped_incomplete if carver else None,
            )
            self._diagnosis = diagnose(self._scan_record)
            self._log_scan_result(self._scan_record, self._diagnosis)
            if self._closing:
                if not self._ml_active:   # otherwise closed by _on_ml_finished
                    self._on_close()
                return
            self._show_health()
        if scan_status == "completed":
            self._progress.set(1.0)

        # Preserve artifacts recovered before a partial or failed scan.
        for cf in results:
            self._add_table_row(cf)
        self._table_count_label.configure(text=f"{len(results)} files recovered")

        elapsed = time.monotonic() - self._session_start if self._session_start else 0
        m, s    = divmod(int(elapsed), 60)
        h, m    = divmod(m, 60)
        range_details = "\n".join(
            f"0x{item.offset:X} + {item.length} bytes ({item.error})"
            for item in unreadable_ranges
        )

        if scan_status == "partial":
            self._status_var.set(
                f"Partial scan — {len(results)} file(s) recovered; unreadable source regions found."
            )
            message = (
                f"The scan continued, but {len(unreadable_ranges)} source region(s) "
                "could not be read. The listed recovered files were preserved.\n\n"
                + range_details
            )
            messagebox.showwarning("Partial Scan", message)
        elif scan_status == "cancelled":
            self._status_var.set(
                f"Scan cancelled — {len(results)} file(s) recovered; source was not fully scanned."
            )
            if unreadable_ranges:
                messagebox.showwarning(
                    "Cancelled Partial Scan",
                    "The scan was cancelled before completion. These source regions "
                    "also could not be read:\n\n" + range_details,
                )
        elif scan_status == "failed":
            self._status_var.set(
                f"Scan failed — {len(results)} file(s) recovered before the fatal error."
            )
            details = error or "Fatal source read error."
            if unreadable_ranges:
                details += "\n\nUnreadable source regions:\n" + range_details
            details += f"\n\n{len(results)} previously recovered file(s) remain listed and saved."
            messagebox.showerror("Scan Failed", details)
        else:
            suspect = sum(not cf.intact for cf in results)
            note = f" {suspect} marked Suspect (damaged or incomplete)." if suspect else ""
            self._status_var.set(
                f"Scan complete — {len(results)} file(s) recovered in "
                f"{h:02d}:{m:02d}:{s:02d}.{note}"
            )

        if self._ml_active:
            self._status_var.set(
                self._status_var.get() + "  ML analysis is still running; Stop ends it.")

    def _show_health(self) -> None:
        """Show the diagnosis.  A report has to wait for a running ML analysis."""
        self._health_label.configure(
            text=f"Scan health: {self._diagnosis.health}  |  "
                 f"{self._diagnosis.count(CRITICAL)} critical, "
                 f"{self._diagnosis.count(WARNING)} warning(s)",
            text_color=HEALTH_COLORS[self._diagnosis.health],
        )
        self._btn_diagnosis.configure(state="normal")
        self._btn_report.configure(state="disabled" if self._ml_active else "normal")

    def _open_report_dialog(self) -> None:
        """Ask for the case details of the latest scan's report."""
        if self._scan_record is not None and not self._is_scanning:
            ReportDialog(self, self._scan_record, self._audit)

    # ──────────────────────────────────────────────────────────────────────
    # Table helpers
    # ──────────────────────────────────────────────────────────────────────

    def _add_table_row(self, cf: CarvedFile) -> None:
        """Insert one recovered-file row into the Treeview."""
        n = len(self._tree.get_children())
        tag = "even" if n % 2 == 0 else "odd"
        self._tree.insert(
            "", "end",
            values=(
                cf.name,
                cf.file_type,
                CONVENTIONAL,
                cf.offset_hex,
                cf.human_size,
                cf.condition,
                cf.md5[:8] + "…",
                cf.export_path,
            ),
            tags=(tag,),
        )
        # Auto-scroll to last row
        children = self._tree.get_children()
        if children:
            self._tree.see(children[-1])

        self._table_count_label.configure(text=f"{n + 1} files recovered")

    # ──────────────────────────────────────────────────────────────────────
    # Elapsed-time ticker
    # ──────────────────────────────────────────────────────────────────────

    def _tick_timer(self) -> None:
        """Updates the elapsed-time display every second."""
        if self._is_scanning and self._session_start:
            elapsed = time.monotonic() - self._session_start
            h, rem  = divmod(int(elapsed), 3600)
            m, s    = divmod(rem, 60)
            self._elapsed_var.set(f"{h:02d}:{m:02d}:{s:02d}")
        self.after(1000, self._tick_timer)
        # Checked here because entries are also written by the scan thread.
        problem = self._audit.last_error if self._audit is not None else None
        if problem and problem != self._audit_warned:
            self._audit_warned = problem
            messagebox.showwarning(
                "Audit Log Problem",
                "Some events could not be saved to the audit log, so the audit history "
                f"will be incomplete.\n\n{self._audit.path}\n{problem}",
            )

    # ──────────────────────────────────────────────────────────────────────
    # Utility
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def _human(n: int) -> str:
        value = float(n)
        for s in ("B", "KiB", "MiB", "GiB", "TiB"):
            if value < 1024.0:
                return f"{int(value)} {s}" if s == "B" else f"{value:.1f} {s}"
            value /= 1024.0
        return f"{value:.1f} PiB"


# ══════════════════════════════════════════════════════════════════════════════
# ReportDialog
# ══════════════════════════════════════════════════════════════════════════════

class ReportDialog(ctk.CTkToplevel):
    """Collects case details and writes the report for one finished scan."""

    def __init__(
        self, app: SmartAutopsyApp, record: ScanRecord, audit_log: Optional[AuditLog] = None
    ) -> None:
        super().__init__(app)
        self._record = record
        self._audit  = audit_log
        self._busy   = False

        self.title("Generate Investigation Report")
        self.geometry("560x560")
        self.minsize(480, 520)
        self.configure(fg_color=C["bg_panel"])
        self.transient(app)
        self.protocol("WM_DELETE_WINDOW", self._close)

        # Packed first so the buttons stay visible in a small window.
        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.pack(side="bottom", fill="x", padx=18, pady=(6, 16))
        self._btn_generate = ctk.CTkButton(
            buttons, text="Generate Report", height=36, font=FONT_LABEL,
            fg_color=C["btn_start"], hover_color=C["btn_start_hv"],
            command=self._generate,
        )
        self._btn_generate.pack(side="right")
        self._btn_close = ctk.CTkButton(
            buttons, text="Close", height=36, width=80, font=FONT_LABEL,
            fg_color=C["bg_input"], hover_color=C["border"],
            command=self._close,
        )
        self._btn_close.pack(side="right", padx=8)
        self._status = ctk.CTkLabel(
            buttons, text="", font=FONT_SMALL, text_color=C["fg_secondary"], anchor="w",
        )
        self._status.pack(side="left", fill="x", expand=True)

        form = ctk.CTkFrame(self, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=18, pady=(8, 0))

        self._case_entry = self._entry(form, "CASE ID (OPTIONAL)")
        self._investigator_entry = self._entry(form, "INVESTIGATOR (OPTIONAL)")

        SmartAutopsyApp._section_label(form, "INVESTIGATION NOTES (OPTIONAL)")
        self._notes = ctk.CTkTextbox(
            form, height=110, font=FONT_SMALL, fg_color=C["bg_input"],
            text_color=C["fg_primary"], border_width=1, border_color=C["border"],
        )
        self._notes.pack(fill="both", expand=True)

        SmartAutopsyApp._section_label(form, "FORMAT")
        formats = ctk.CTkFrame(form, fg_color="transparent")
        formats.pack(fill="x")
        self._format_vars: Dict[str, tk.BooleanVar] = {}
        for name in ("pdf", "json"):
            var = self._format_vars[name] = tk.BooleanVar(self, value=True)
            ctk.CTkCheckBox(
                formats, text=name.upper(), variable=var, font=FONT_SMALL,
                text_color=C["fg_primary"], fg_color=C["btn_browse"],
                hover_color=C["btn_browse_hv"], border_color=C["border"],
            ).pack(side="left")

        SmartAutopsyApp._section_label(form, "SAVE REPORT IN")
        row = ctk.CTkFrame(form, fg_color="transparent")
        row.pack(fill="x")
        self._dest_var = tk.StringVar(self, value=record.output_dir or "")
        ctk.CTkEntry(
            row, textvariable=self._dest_var, height=34, font=FONT_SMALL,
            fg_color=C["bg_input"], border_color=C["border"], text_color=C["fg_primary"],
        ).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ctk.CTkButton(
            row, text="…", width=36, height=34, font=FONT_LABEL,
            fg_color=C["btn_browse"], hover_color=C["btn_browse_hv"],
            command=self._browse,
        ).pack(side="left")

        # A window can only be grabbed once it is on screen.
        self.wait_visibility()
        self.grab_set()

    @staticmethod
    def _entry(parent: ctk.CTkFrame, label: str) -> ctk.CTkEntry:
        SmartAutopsyApp._section_label(parent, label)
        entry = ctk.CTkEntry(
            parent, height=34, font=FONT_SMALL, fg_color=C["bg_input"],
            border_color=C["border"], text_color=C["fg_primary"],
        )
        entry.pack(fill="x")
        return entry

    def _browse(self) -> None:
        path = filedialog.askdirectory(
            parent=self, title="Select Report Folder", initialdir=self._dest_var.get(),
        )
        if path:
            self._dest_var.set(path)

    def _close(self) -> None:
        if not self._busy:
            self.destroy()

    def _generate(self) -> None:
        """Read the form and write the report in a background thread."""
        case = CaseInfo(
            case_id=self._case_entry.get(),
            investigator=self._investigator_entry.get(),
            notes=self._notes.get("1.0", "end-1c"),
        )
        formats = [name for name, var in self._format_vars.items() if var.get()]
        self._set_busy(True)
        threading.Thread(
            target=self._worker, args=(case, formats, self._dest_var.get()), daemon=True,
        ).start()

    def _worker(self, case: CaseInfo, formats: List[str], destination: str) -> None:
        investigation, history = self._record.investigation_id, None
        if self._audit is not None and investigation:
            try:
                history = self._audit.history(investigation)
            except OSError as exc:
                log.error("Audit history could not be read: %s", exc)
        try:
            paths, error = generate_report(
                self._record, case, formats, destination, history), None
        except ReportError as exc:
            paths, error = [], str(exc)
        if self._audit is not None and investigation:
            self._audit.record(
                investigation, audit.REPORT_GENERATED,
                audit.FAILURE if error else audit.SUCCESS,
                f"Report not generated: {error}" if error else "Report generated.",
                formats=formats, files=paths, folder=destination,
                case_id=case.case_id.strip() or None,
            )
        self.after(0, self._finished, paths, error)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self._btn_generate.configure(state=state)
        self._btn_close.configure(state=state)
        self._status.configure(text="Generating report…" if busy else "")

    def _finished(self, paths: List[str], error: Optional[str]) -> None:
        self._set_busy(False)
        if error is not None:
            messagebox.showerror("Report Not Generated", error, parent=self)
            return
        messagebox.showinfo("Report Generated", "Saved to:\n\n" + "\n".join(paths), parent=self)
        self.destroy()


# ══════════════════════════════════════════════════════════════════════════════
# DiagnosticsDialog
# ══════════════════════════════════════════════════════════════════════════════

class DiagnosticsDialog(ctk.CTkToplevel):
    """Shows the diagnostic findings of one scan."""

    _GROUPS = (
        (CRITICAL, "CRITICAL ISSUES", "fg_danger"),
        (WARNING,  "WARNINGS",        "fg_warning"),
        (INFO,     "INFORMATION",     "fg_accent"),
    )

    def __init__(self, app: SmartAutopsyApp, diagnosis: Diagnosis) -> None:
        super().__init__(app)
        self.title("Smart Scan Diagnostics")
        self.geometry("680x620")
        self.minsize(520, 400)
        self.configure(fg_color=C["bg_panel"])
        self.transient(app)

        ctk.CTkLabel(
            self, text=f"Scan health: {diagnosis.health}", font=FONT_TITLE,
            text_color=HEALTH_COLORS[diagnosis.health], anchor="w",
        ).pack(fill="x", padx=18, pady=(16, 0))
        ctk.CTkLabel(
            self, text=diagnosis.summary, font=FONT_LABEL, text_color=C["fg_primary"],
            anchor="w", justify="left", wraplength=640,
        ).pack(fill="x", padx=18, pady=(2, 8))

        box = ctk.CTkTextbox(
            self, font=FONT_LABEL, wrap="word", fg_color=C["bg_card"],
            text_color=C["fg_primary"],
        )
        box.pack(fill="both", expand=True, padx=18, pady=(0, 16))
        for severity, _, color in self._GROUPS:
            box.tag_config(severity, foreground=C[color])
        box.tag_config("muted", foreground=C["fg_secondary"])

        box.insert("end", "RECOMMENDED NEXT STEPS\n", "muted")
        for number, step in enumerate(diagnosis.next_steps, start=1):
            box.insert("end", f"{number}. {step}\n")
        for severity, heading, _ in self._GROUPS:
            group = [item for item in diagnosis.findings if item.severity == severity]
            box.insert("end", f"\n{heading} ({len(group)})\n", severity)
            for item in group:
                certainty = ("Confirmed by the scan" if item.certainty == CONFIRMED
                             else "Possible explanation, not confirmed")
                box.insert("end", f"• {item.title}\n", severity)
                box.insert("end", f"{certainty}\n", "muted")
                box.insert("end", f"{item.detail}\n\n")
        box.configure(state="disabled")


# ══════════════════════════════════════════════════════════════════════════════
# MLResultsDialog
# ══════════════════════════════════════════════════════════════════════════════

class MLResultsDialog(ctk.CTkToplevel):
    """Shows the ML fragment analysis of one scan."""

    def __init__(self, app: SmartAutopsyApp, summary: Dict[str, Any]) -> None:
        super().__init__(app)
        self.title("ML Fragment Analysis")
        self.geometry("760x640")
        self.minsize(520, 400)
        self.configure(fg_color=C["bg_panel"])
        self.transient(app)
        box = ctk.CTkTextbox(
            self, font=FONT_LABEL, wrap="word", fg_color=C["bg_card"],
            text_color=C["fg_primary"],
        )
        box.pack(fill="both", expand=True, padx=18, pady=16)
        box.tag_config("heading", foreground=C["fg_header"])
        box.tag_config("muted", foreground=C["fg_secondary"])
        for tag, text in self._lines(summary):
            box.insert("end", text + "\n", tag)
        box.configure(state="disabled")

    @staticmethod
    def _lines(summary: Dict[str, Any]) -> List[Tuple[str, str]]:
        model, coverage = summary["model"], summary["coverage"]
        kinds, rebuilt = summary["classification"], summary["reconstruction"]
        lines = [
            ("heading", "STATUS"),
            ("", f"{ML_STATE_TEXT[summary['status']].capitalize()}. {summary['message']}"),
            ("", f"Model: {model['name']} {model['file']}" if model else "Model: not loaded"),
            ("heading", "\nCLASSIFICATION"),
            ("muted", "A score is the model's confidence in the type of one fragment. It does "
                      "not show that fragments belong together."),
            ("", f"Fragments analysed: {coverage['blocks_analyzed']:,} "
                 f"({coverage['block_size']:,} bytes each)"),
            ("", f"Candidate fragments: {kinds['candidate_fragments']:,}   "
                 f"Uncertain: {kinds['uncertain_fragments']:,}"),
            ("", f"Not analysed: {coverage['blocks_blank']:,} blank, "
                 f"{coverage['blocks_incomplete']:,} incomplete, "
                 f"{coverage['blocks_failed']:,} failed, "
                 f"{coverage['blocks_beyond_workspace_limit']:,} beyond the workspace limit"),
            ("", "Predicted types: " + (", ".join(
                f"{kind.upper()} {count:,}"
                for kind, count in kinds["predicted_types"].items()) or "none")),
        ]
        if kinds["fragment_list"]:
            lines.append(("", f"Full list: {kinds['fragment_list']['location']}"))
        lines += [
            ("heading", "\nRECONSTRUCTION"),
            ("", f"Attempts: {rebuilt['attempts']:,}   Validated: {rebuilt['validated']:,}   "
                 f"Inconclusive: {rebuilt['inconclusive']:,}   "
                 f"Not fragmented: {rebuilt['stored_in_one_piece']:,}"),
        ]
        for item in summary["reconstructed_files"]:
            lines += [("", f"\n• {item['filename']}  ({item['size_bytes']:,} bytes)"),
                      ("muted", "Fragments: " + ", ".join(
                          f"0x{part['disk_offset']:X} + {part['length']:,}"
                          for part in item["fragments"])),
                      ("muted", "Checks: " + "; ".join(item["validation_checks"])),
                      ("muted", f"SHA-256: {item['sha256']}")]
        for item in summary["inconclusive_attempts"]:
            where = "" if item["start_offset"] is None else f" at 0x{item['start_offset']:X}"
            lines.append(("", f"\n• {item['file_type']}{where}: {item['reason']}"))
        lines += [("", f"Not saved: {error}") for error in rebuilt["export_errors"]]
        return lines


# ══════════════════════════════════════════════════════════════════════════════
# AuditHistoryDialog
# ══════════════════════════════════════════════════════════════════════════════

class AuditHistoryDialog(ctk.CTkToplevel):
    """Read-only view of the audit log, one investigation at a time."""

    def __init__(
        self, app: SmartAutopsyApp, audit_log: AuditLog, selected: Optional[str] = None
    ) -> None:
        super().__init__(app)
        self._audit = audit_log
        self.title("Investigation Audit History")
        self.geometry("1080x680")
        self.minsize(820, 520)
        self.configure(fg_color=C["bg_panel"])
        self.transient(app)

        SmartAutopsyApp._section_label(self, "   INVESTIGATIONS (NEWEST FIRST)")
        self._list = self._table((
            ("Investigation ID", 230), ("Started", 200), ("Events", 60),
            ("Failures", 70), ("Source", 420),
        ), height=6)
        SmartAutopsyApp._section_label(self, "   EVENTS")
        self._events = self._table((
            ("No.", 45), ("Time", 200), ("Event", 170), ("Result", 90), ("Description", 500),
        ), height=12, expand=True)
        for result, color in ((audit.FAILURE, "fg_danger"), (audit.WARNING, "fg_warning"),
                              (audit.CANCELLED, "fg_secondary")):
            self._events.tag_configure(result, foreground=C[color])

        self._details = ctk.CTkTextbox(
            self, height=120, font=FONT_MONO, fg_color=C["bg_card"],
            text_color=C["fg_primary"], state="disabled",
        )
        self._details.pack(fill="x", padx=14, pady=8)
        self._note = ctk.CTkLabel(
            self, text="", font=FONT_SMALL, text_color=C["fg_secondary"], anchor="w",
        )
        self._note.pack(fill="x", padx=14, pady=(0, 10))

        self._entries: Dict[str, dict] = {}
        self._list.bind("<<TreeviewSelect>>", lambda _: self._show_events())
        self._events.bind("<<TreeviewSelect>>", lambda _: self._show_details())
        self._load(selected)

    def _table(self, columns, height: int, expand: bool = False) -> tk.ttk.Treeview:
        host = tk.Frame(self, bg=C["bg_card"])
        host.pack(fill="both", expand=expand, padx=14)
        tree = tk.ttk.Treeview(
            host, columns=[name for name, _ in columns], show="headings", height=height,
            style="SA.Treeview", selectmode="browse",
        )
        for name, width in columns:
            tree.heading(name, text=name)
            tree.column(name, width=width, minwidth=40, anchor="w",
                        stretch=name == columns[-1][0])
        bar = tk.ttk.Scrollbar(host, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return tree

    def _load(self, selected: Optional[str]) -> None:
        try:
            investigations, unreadable = self._audit.investigations()
        except OSError as exc:
            self._note.configure(text=f"The audit log could not be read: {exc}",
                                 text_color=C["fg_danger"])
            return
        for item in investigations:
            self._list.insert("", "end", iid=item["investigation_id"], values=(
                item["investigation_id"], item["started_at"], item["events"],
                item["results"][audit.FAILURE], item["source"] or "Not recorded",
            ))
        note = f"Read-only view of {self._audit.path}"
        if unreadable:
            note += f"  |  {unreadable} unreadable line(s) in the file"
        self._note.configure(text=note if investigations else "No investigations recorded yet.")
        ids = [item["investigation_id"] for item in investigations]
        if ids:
            current = selected if selected in ids else ids[0]
            self._list.selection_set(current)
            self._list.see(current)

    def _show_events(self) -> None:
        selection = self._list.selection()
        if not selection:
            return
        try:
            history = self._audit.history(selection[0])
        except OSError as exc:
            self._note.configure(text=f"The audit log could not be read: {exc}",
                                 text_color=C["fg_danger"])
            return
        self._events.delete(*self._events.get_children())
        self._entries = {}
        for entry in history.entries:
            row = self._events.insert("", "end", tags=(entry["result"],), values=(
                entry["sequence"], entry["timestamp"],
                entry["event"].replace("_", " ").capitalize(), entry["result"],
                " ".join(entry["description"].split()),
            ))
            self._entries[row] = entry
        self._set_details(
            f"{history.missing_entries} entries of this investigation are missing."
            if history.missing_entries else "Select an event to see its details.")

    def _show_details(self) -> None:
        selection = self._events.selection()
        if selection:
            entry = self._entries[selection[0]]
            self._set_details(entry["description"] + "\n\n" + "\n".join(
                f"{key.replace('_', ' ')}: "
                + (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
                for key, value in entry["details"].items() if value is not None))

    def _set_details(self, text: str) -> None:
        self._details.configure(state="normal")
        self._details.delete("1.0", "end")
        self._details.insert("1.0", text)
        self._details.configure(state="disabled")
