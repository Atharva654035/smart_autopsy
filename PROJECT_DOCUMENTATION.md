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
  - Columns: File Name, Type, Recovery, Start Offset, Size, Condition, MD5 (first 8 characters), Export Path. SHA-256 is computed but not shown.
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

### 3.8 ML Fragment Analysis (`core/ml/`, optional)

#### Purpose
The carver follows a file from its header to its end, so it needs the file in one piece. When a deleted file was stored in several places, only its beginning can be found that way. This subsystem copies the blocks that the scanner reads, uses FiFTy to estimate the file type of each one, and tries to put fragmented files back together. It is separate from the carver, off by default, and never changes conventional results.

#### Classification is not reconstruction
- **Classification** (FiFTy) answers "what type of file does this block look like?". A score is the model's confidence in that type. It is **not** a probability that two blocks belong together.
- **Reconstruction** answers "which blocks form this file, and in what order?". FiFTy cannot do this. It is done by `reconstruction.py`, which accepts an order only if the format's own checksums prove it. Predictions only decide which blocks are tried first.

#### How it works
1. `AnalysisScanner`, a `DriveScanner` with the same behaviour, hands a copy of each window to the analysis. The evidence is read once, by one thread.
2. `fragment_store.py` cuts the data into 4096- or 512-byte blocks on a fixed grid and keeps their absolute offsets. Overlaps are skipped, data is never joined across an unreadable region, padding and blank blocks are dropped (except the first one after data, which can hold the end of a file; it is not classified), and blocks cut by a gap or by the end of the data are counted but not used. Blocks wait in a temporary workspace (`.ml_workspace_…`) in the export folder, which has passed the storage safety check. It is deleted at the end.
3. One worker thread classifies the blocks and stores the best three types and scores of each.
4. After the scan, the worker looks for PNG headers and ZIP end records and follows each file cluster by cluster:
   - **PNG**: when a chunk's CRC-32 no longer matches, other clusters are tried until it does. The CRC of every combination is calculated from one CRC per cluster, so 100,000 clusters take seconds. The image data must also keep decompressing correctly.
   - **ZIP / DOCX**: the central directory gives the position, name and CRC-32 of every entry. Clusters must have the right local header at the right position, and every entry must match its CRC-32.
   If no PNG header and no ZIP end record is found outside the recovered files, nothing is attempted, and the result says why.
5. The result is checked again from the beginning (`validation.py`): every checksum, the exact decoded size, and no unexplained bytes.
6. If the file cannot be completed, if two different files would both pass, or if a search limit is reached, the attempt is reported as **inconclusive** and nothing is exported. Missing bytes are never filled in.

Validated files are saved as `ml_reconstructed_NNNNN` through the same checks as reports: the storage must be separate, the device must still be the scanned one, and existing files are never overwritten. The list of all classified blocks is saved as `ml_fragments_NNNNN.csv`.

#### Supported types
| Type | Classified | Reassembled | Proof |
|---|:---:|:---:|---|
| PNG | yes | yes | CRC-32 of every chunk, Adler-32 and exact size of the image |
| ZIP, DOCX | yes | yes | CRC-32 of every entry, agreement with the central directory |
| JPEG, PDF, GIF, MP3 | yes | **no** | These formats have no checksum over their contents |
| Other FiFTy types | yes | no | Counted only |

#### The FiFTy models
- FiFTy's own program needs TensorFlow 1.x and cannot run on Python 3.9 or newer. Its published weights are therefore read with `h5py` and evaluated with NumPy. The results were compared with TensorFlow 2 on real files: all best labels were equal, and scores differed by less than 0.0001.
- Scenario 1 (75 types) is used because it is the only one with PNG, ZIP and DOCX as separate types. There are models for 4096-byte blocks (`4096_1`, and the faster `4096_1_lighter`) and for 512-byte blocks (`512_1`).
- **Accuracy is limited.** The paper reports about 78% for 4096-byte blocks on its own test set. In a small test for this project (72 blocks per type), all GIF blocks were recognised, but no PNG block and only 8 ZIP blocks were. PNG, ZIP and JPEG blocks usually got the label of another compressed or container format, such as PPTX or PDF. Treat labels as hints. Reconstruction does not depend on them.
- The models are not included and never downloaded by the application. Source, checksums and license (Apache-2.0): `core/ml/models/README.md`.

#### Installing and using it
```bash
pip install -r requirements-ml.txt
python3 -m core.ml.install_models            # or: --from /path/to/fifty (offline)
```
With the Debian package: `sudo apt install python3-numpy python3-h5py`, then `cd /usr/share/smartautopsy && python3 -B -m core.ml.install_models`.

Tick **ML fragment analysis** before a scan and choose a model; untick it to switch the analysis off. If packages or models are missing, the scan runs normally and the reason is shown, logged and reported. **Stop** ends the scan and the analysis. After the scan, **Start** and **Generate Report** become available when the analysis has ended.

The **Recovery** column shows how each row was obtained: *Conventional*, *ML-assisted*, *ML inconclusive* or *ML fragment* (classified, not reassembled). **ML Results** shows the details. The audit log records whether the analysis was enabled, the model, classification totals, every attempt with its offsets, and every export with its hashes. Reports get a separate ML section (JSON schema 1.2); without the analysis they are unchanged (1.1).

#### Performance
Measured on a 16-thread desktop CPU, without a GPU:

| Model | Blocks/s | MiB/s | 1 GiB takes |
|---|---:|---:|---:|
| 4096 | 96 | 0.37 | about 45 min |
| 4096, faster | 184 | 0.72 | about 25 min |
| 512 | 567 | 0.28 | about 60 min |

- Extra memory: about 165 to 230 MiB while classifying, plus about 30 bytes per block.
- The workspace holds at most 1 GiB (`SMART_AUTOPSY_ML_WORKSPACE_MIB` changes this) and always leaves 2 GiB free for recovered files. Later blocks are not analysed, and their number is reported.
- The analysis uses half of the processor cores at low priority.

#### Known limitations
- At most one break inside a single PNG chunk or ZIP entry can be solved. A file may have any number of breaks in total, but an image or entry stored as one large unit can have only one.
- The central directory of a ZIP must be in one piece. ZIP64, encrypted archives and compression methods other than Stored and Deflate are not supported.
- Files must start at a 512-byte sector, and fragments must be whole clusters. Clusters of 4096 bytes are tried first, then 2048, 1024 and 512 bytes, with either block size of the model. Larger clusters need no extra step.
- A file is not found if its header was overwritten, or if one of its clusters is blank, unreadable, in an incomplete block at the end of the source, or beyond the workspace limit.
- A search is limited to 60 seconds per file, for all cluster sizes together. Very large ZIP entries that were stored without compression may reach it.
- A matching checksum shows that the data is consistent. It is not proof of origin.
- If the application is killed, the workspace folder remains in the export folder. It contains evidence data; delete it by hand.

---

## 4. Current Repository Structure

```
smart_autopsy/
├── main.py                     # Primary entry point & initialization
├── requirements.txt            # Python dependencies (customtkinter, pillow, reportlab)
├── requirements-ml.txt         # Optional dependencies (numpy, h5py)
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
│   ├── carver.py               # Module 2: File carving engine & hashing
│   └── ml/                     # Optional ML fragment analysis (see 3.8)
│       ├── fifty_adapter.py       # Runs the pretrained FiFTy models
│       ├── fragment_store.py      # Disk-backed blocks and their metadata
│       ├── fragment_classifier.py # Labels, scores and summaries
│       ├── reconstruction.py      # Finds the order of the fragments
│       ├── validation.py          # Final check of a reassembled file
│       ├── pipeline.py            # Background worker, exports and results
│       ├── install_models.py      # Installs the models (run by hand)
│       └── models/README.md       # Model source, checksums and license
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
| **ML Fragment Analysis** | ✅ Optional | FiFTy classification; reassembly of fragmented PNG, ZIP and DOCX only (see 3.8). |
| **Logging & Error Handling** | ✅ Complete | Dual-logging to console and `smart_autopsy.log`, non-root advisory warnings. |
| **Linux Environment Compatibility**| ✅ Complete | Resolved Kali PEP 668 virtual environment execution and `sudo` path resolution. |

---

## 7. Upcoming Roadmap

1. **Module 4: Advanced Deep Carving & Fragment Reassembly**:
   - Checksum-based reassembly of PNG, ZIP and DOCX is complete (see 3.8). Formats without checksums, such as JPEG and PDF, are not implemented.
   - Filesystem header parsing (reading partial MFT / Inode tables when present).
2. **Module 5: Shannon Entropy & Encryption Analysis**:
   - Graph entropy across drive sectors to visualize encrypted containers vs plain unallocated space.
3. **Module 6: Forensic Evidence Reporting**:
   - PDF and JSON reports are complete (see 3.4). HTML reports are not implemented.
