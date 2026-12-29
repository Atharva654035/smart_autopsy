# Smart Autopsy — Project Documentation & Progress Report
**Intelligent Digital Forensics & File Carving Platform for Linux Workstations**

---

## 1. Executive Summary & Operational Context

**Smart Autopsy** is a modular, high-performance digital forensics workstation application designed for digital forensics investigators and recovery engineers. 

When digital evidence media (such as physical hard drives, SSDs, USB drives, or forensic disk images) arrive in the lab, file systems (FAT32, NTFS, EXT4, etc.) are frequently corrupted, partitioned over, deleted, or unallocated. **Smart Autopsy** bypasses traditional operating system file system drivers and file allocation tables by reading low-level storage sectors directly (`/dev/sdb`, `/dev/nvme0n1`, etc.). It performs automated, signature-based file carving, validates recovered data, computes cryptographic hashes for legal evidence chains of custody, and prevents evidence contamination.

---

## 2. System Architecture & Pipeline

The system is structured as an extensible pipeline:

```
┌────────────────────────────────┐
│   Physical Storage Device      │  or  Forensic Disk Images
│     (/dev/sdb, /dev/sdc)       │      (.dd, .img, .raw)
└───────────────┬────────────────┘
                │
                ▼
┌────────────────────────────────┐
│   Module 1: Scanner Engine     │  • lsblk --json device discovery
│     (core/scanner.py)          │  • BLKGETSIZE64 ioctl sizing
└───────────────┬────────────────┘  • Chunked, read-only streaming
                │ (raw binary generator)
                ▼
┌────────────────────────────────┐
│   Module 2: Carver Engine      │  • Contiguous buffer (boundary protection)
│     (core/carver.py)           │  • Header search + structural parsing
└───────────────┬────────────────┘  • Write-back protection gate (core/safety.py)
                │                   • Simultaneous MD5 + SHA-256 hash generation
                ▼
┌────────────────────────────────┐
│   Module 3: Forensic GUI       │  • CustomTkinter dark-mode dashboard
│     (gui/dashboard.py)         │  • ttk.Treeview evidence table
└────────────────────────────────┘  • Thread-safe progress & control dispatch
```

---

## 3. Detailed Component Breakdown

### 3.1 Module 1: Data Acquisition & Raw Sector Reader (`core/scanner.py`)
- **Device Discovery (`list_physical_drives`)**:
  - Enumerates block devices via `lsblk --json --bytes`, including mountpoints, parent disk, transport, serial and major/minor numbers.
  - Lists every device and flags mounted disks and the disk running the system.
- **Source Validation (`validate_physical_source`)**:
  - Refuses to scan a disk that is mounted, contains the running system, or cannot be identified reliably.
  - Repeats the check before and after opening, in case the device was swapped.
- **Physical Sector Reader (`DriveScanner`)**:
  - Read-only access: `os.open(..., O_RDONLY)` for devices, `open(path, "rb")` for images.
  - Query device size on Linux via low-level `ioctl` using `BLKGETSIZE64` (`0x80081272`).
  - Streams data as a Python generator (`read_blocks()`). The default chunk is 2 MiB; the GUI uses 64 KiB. Each chunk is prefixed with the previous 4 KiB.
  - Records and skips unreadable ranges, and stops after more than 8 consecutive read errors.
  - EnCase images (`.E01`) are compressed and are refused; convert them to raw first.

### 3.2 Module 2: File Carver Engine (`core/carver.py`)
- **Matching Across Chunk Boundaries**:
  - Fresh bytes are appended to one contiguous buffer, so headers and file ends that cross a chunk edge are not missed.
- **Resuming at the True End**:
  - The parsers in `core/parsers.py` report where each file ends, and the search continues from there.
  - A rejected or damaged candidate is searched again from just after its header, so it cannot hide the files behind it.
  - Bytes on opposite sides of an unreadable range are never joined into one file.
- **Supported File Signatures** (and how the end is found):
  - **JPEG** (`.jpg`): `FF D8 FF E0/E1/E2/DB`; walks segments and all scans to `FF D9`
  - **PDF** (`.pdf`): `%PDF`; first `%%EOF` not followed by more of the same document
  - **PNG** (`.png`): `\x89PNG\r\n\x1a\n`; walks chunks and checks each CRC to `IEND`
  - **ZIP** (`.zip`): `PK\x03\x04`; the full end record (`PK\x05\x06`) belonging to this archive
  - **DOCX / Office** (`.docx`): `PK\x03\x04\x14\x00\x06\x00`; same as ZIP
  - **MP3** (`.mp3`): `ID3` / `FF FB`; at least 3 consecutive valid frames
  - **GIF** (`.gif`): `GIF87a` / `GIF89a`; walks blocks to the trailer
  - Headers are sorted in descending order of length so specific file formats (e.g., DOCX) take precedence over general formats (e.g., ZIP).
- **Critical Forensic Safety Gate (`SafetyViolationError`)**:
  - `core/safety.py` maps the source and the export folder to their physical disks through Linux sysfs, including partitions, RAID, device-mapper and loop devices.
  - Refuses to continue if separation cannot be proven. A disk image must therefore be on a different physical drive from the export folder.
  - **Strictly refuses** to export carved files back onto the source evidence drive, preventing catastrophic destruction of unallocated sectors.
- **Cryptographic Evidence Verification**:
  - Concurrently computes **MD5** and **SHA-256** checksums for every carved file.
  - Generates unique hex offset identifiers (`0x0001A400`) and metadata records (`CarvedFile`).
- **Memory & Allocation Guard**:
  - Per-format size caps (`FORMAT_MAX_BYTES`): JPEG 50 MiB; PNG, GIF, ZIP and DOCX 100 MiB; MP3 150 MiB; PDF 250 MiB.
  - Files smaller than 4 KiB are discarded as fragments.
- **Condition of Recovered Files**:
  - Files with detected damage get `_suspect` in their name and `Suspect` in the table.
  - PNG and ZIP/DOCX contents are verified by checksum. JPEG, GIF, PDF and MP3 have no checksum, so `OK` only means that their structure is complete; overwritten or fragmented data inside can go unnoticed.
- **Ownership (`core/ownership.py`)**:
  - Under `sudo`, recovered files are handed to the user who ran `sudo`, and the default export folder is in that user's home.

### 3.3 Forensic Dashboard GUI (`gui/dashboard.py`)
- Built using **CustomTkinter** with a dark cybersecurity-themed interface.
- **Top Header**: Live dynamic badge displaying execution status:
  - 🟢 `ROOT` (full raw block-device access)
  - 🔴 `NOT ROOT` (disk images only)
- **Left Control Panel**:
  - Device dropdown (filled at startup and by the Refresh Drives button).
  - Disk image file picker (`.dd`, `.img`, `.raw`, `.iso`, `.bin`).
  - Export directory selector.
  - File-type checkboxes (JPEG, PDF, PNG, ZIP, MP3, GIF, DOCX; at least one is required).
  - Real-time progress bar, speed indicators, and dynamic elapsed time counter.
  - Asynchronous Start / Stop controls.
- **Right Evidence Panel**:
  - `ttk.Treeview` styled table, filled when the scan ends. The file count updates during the scan.
  - Columns: File Name, Type, Start Offset, Size, Condition, MD5 (first 8 characters), Export Path. SHA-256 is computed but not shown.
  - Alternating row styling and auto-scroll to latest carved artifact.
- **Threading Model**:
  - File carving executes in a background daemon thread (`threading.Thread`).
  - Thread-safe UI updates use `widget.after()` callbacks to prevent GUI freezing.

### 3.4 Investigation Reports (`core/report.py`)
- **Generate Report** becomes available when a scan has completed, been cancelled or failed. It writes a PDF, a JSON file or both, with an optional case ID, investigator name and notes.
- Covers the source, scan times, bytes scanned, errors, unreadable regions, and every recovered file with its offset, status, MD5 and full SHA-256.
- Hashes are copied from the scan and recovered files are never opened. Unavailable values are shown as "Unavailable" (`null` in JSON).
- Reports are refused on the evidence source's storage, or if the scanned device is mounted, disconnected or replaced. Existing files are never overwritten.
- Also includes the investigation ID, scan diagnostics and the audit history up to the moment of generation, with the same data in both formats.
- PDF pages carry the project logo (`assets/logo.png`), a faint logo watermark, a header, a footer and page numbers. If the logo file is missing, the project name is used instead.
- A report covers the latest scan in the current session only. It is not a chain-of-custody record.

### 3.5 Investigation Audit Log (`core/audit.py`)
- Each scan attempt is one investigation with its own ID (`INV-…`). It starts when **Start Forensic Scan** passes the basic form checks, and ends when the next scan starts, the scan is refused, or the application closes.
- Events are appended to `~/.local/share/smart_autopsy/audit_log.jsonl` (in the real user's home under `sudo`), one JSON object per line: timestamp, investigation ID, sequence number, event, result, description and details. They also appear in the terminal log.
- Records source selection, safety checks, scan start and end, read errors, each recovered file and its hashes, exports, diagnostics and reports, including failures and cancellations.
- An investigation left open by a crash is closed, and marked as failed if it was scanning, the next time the application starts.
- **Audit History** in the header shows every past investigation, read-only.
- The application only appends to the file, but the log is **not tamper-proof**: anyone who can write to the file can change it. Gaps in the numbering and damaged lines are reported.

### 3.6 Smart Scan Diagnostics (`core/diagnostics.py`)
- Runs after every scan, using only what the scan recorded. It never opens the source or restarts a scan.
- Gives an overall health (Good, Needs attention, Serious problems), findings by severity, and next steps. Each finding is marked as confirmed or as a possible explanation.
- Covers failed, cancelled and incomplete scans, unreadable areas (critical above 1% of the source), files that could not be saved, damaged or skipped files, and file types that were not searched.
- The health line above the results table opens the details.

### 3.7 Application Entry Point (`main.py`)
- Python version verification (requires Python >= 3.9).
- Platform constraint enforcement (Linux forensic workstation environment).
- Dual logging configuration (console stdout + `~/.local/state/smart_autopsy/smart_autopsy.log`, in the real user's home under `sudo`). If the file cannot be written, the application continues with the console log only.
- Window geometry auto-centering on screen.

---

## 4. Current Repository Structure

```
smart_autopsy/
├── main.py                     # Primary entry point & initialization
├── requirements.txt            # Python dependencies (customtkinter, pillow, reportlab)
├── LICENSE                     # GNU General Public License, version 3
├── core/
│   ├── __init__.py             # Exports DriveScanner, FileCarver, CarvedFile
│   ├── safety.py               # Source/destination separation checks
│   ├── report.py               # PDF and JSON investigation reports
│   ├── audit.py                # Append-only investigation audit log
│   ├── diagnostics.py          # Explains problems found in a finished scan
│   ├── ownership.py            # Gives recovered files to the sudo user
│   ├── applog.py               # Runtime log file in the user's home
│   ├── version.py              # The application version
│   ├── parsers.py              # Module 2a: Finds where each file ends
│   ├── scanner.py              # Module 1: Device discovery & raw byte streaming
│   └── carver.py               # Module 2: File carving engine & hashing
├── gui/
│   ├── __init__.py             # Exports SmartAutopsyApp
│   └── dashboard.py            # Module 3: CustomTkinter forensic dashboard
└── tests/                      # Run with: python3 -m unittest discover -s tests
```

---

## 5. Setup & Operational Guide (Kali Linux / Ubuntu)

### 5.1 System Prerequisites
Install the required system packages:
```bash
sudo apt update && sudo apt install -y util-linux python3-venv python3-tk
```

### 5.2 Python Virtual Environment Setup
Because modern Kali Linux and Debian use PEP 668 externally managed environments, use a virtual environment:
```bash
cd ~/smart_autopsy
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 5.3 Running the Application

#### Mode A: Forensic Disk Images (.dd, .img, .raw) — No Root Required
```bash
source .venv/bin/activate
python3 main.py
```

#### Mode B: Physical Block Devices (/dev/sdb, /dev/sdc) — Root Required
Because physical block devices require `sudo`, but `sudo` resets the shell's environment and `PATH`, run using the virtual environment's Python binary:

```bash
# Recommended command:
sudo $(which python3) main.py

# Or via absolute path:
sudo /home/kali/smart_autopsy/.venv/bin/python3 main.py
```

> **X11 Display Permission Fix for Root GUI:**  
> If `sudo` causes `_tkinter.TclError: couldn't connect to display ":0"` or `No protocol specified`:
> ```bash
> xhost +si:localuser:root
> sudo -E $(which python3) main.py
> ```

---

## 6. Progress & Milestones Completed

| Milestone | Status | Details |
|---|:---:|---|
| **Module 1: Data Acquisition** | ✅ Complete | Block device discovery via `lsblk`, size calculation, read-only raw sector streaming. |
| **Module 2: File Carver** | ✅ Complete | Structural parsing, 7 file types, per-format size caps, MD5/SHA-256 calculation. |
| **Forensic Safety Enforcement** | ✅ Complete | Write-back prevention by comparing physical backing devices. |
| **GUI Dashboard Integration** | ✅ Complete | Dark theme CustomTkinter interface, results table, async scan threading. |
| **Logging & Error Handling** | ✅ Complete | Dual-logging to console and `smart_autopsy.log`, non-root advisory warnings. |
| **Linux Environment Compatibility**| ✅ Complete | Resolved Kali PEP 668 virtual environment execution and `sudo` path resolution. |

---

## 7. Upcoming Roadmap

1. **Module 4: Advanced Deep Carving & Fragment Reassembly**:
   - Smart defragmentation heuristics for fragmented media.
   - Filesystem header parsing (reading partial MFT / Inode tables when present).
2. **Module 5: Shannon Entropy & Encryption Analysis**:
   - Graph entropy across drive sectors to visualize encrypted containers vs plain unallocated space.
3. **Module 6: Forensic Evidence Reporting**:
   - PDF and JSON reports are complete (see 3.4). HTML reports are not implemented.
