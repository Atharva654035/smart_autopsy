# Smart Autopsy

> **Intelligent Digital Forensics & File Carving Platform for Linux Workstations**

An advanced, modular digital forensics desktop application for forensic investigators to recover deleted, damaged, and unallocated files from physical storage devices (`/dev/sdb`, `/dev/nvme0n1`) and forensic disk images (`.dd`, `.img`, `.raw`).

---

## 📖 Complete Documentation & Progress
A comprehensive project document covering full architecture, module breakdowns, technical implementation details, operational instructions, and troubleshooting is available in:

👉 **[PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md)**

---

## ⚡ Quick Start (Kali Linux / Ubuntu)

### 1. Setup Virtual Environment & Dependencies
```bash
sudo apt update && sudo apt install -y util-linux python3-venv python3-tk
cd ~/smart_autopsy
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Launching

#### Forensic Disk Images (No Root):
```bash
source .venv/bin/activate
python3 main.py
```

#### Physical Block Devices (Root / Sudo):
```bash
source .venv/bin/activate
sudo $(which python3) main.py
```

*If you encounter an X11 display permission error running with `sudo`:*
```bash
xhost +si:localuser:root
sudo -E $(which python3) main.py
```

---

## 🧩 Optional: ML Fragment Analysis

Conventional recovery finds files that are stored in one piece. This option also tries to reassemble **fragmented PNG, ZIP and DOCX files**. It is off by default, and the application works fully without it.

```bash
source .venv/bin/activate
pip install -r requirements-ml.txt          # numpy and h5py; no TensorFlow, no GPU
python3 -m core.ml.install_models           # FiFTy models, about 8 MB, checked by SHA-256
```

Then tick **ML fragment analysis** above the results table before starting a scan. The scan itself finishes as usual, and the analysis continues in the background until it is done or you press **Stop**.

- It is slow: about 0.4 MiB/s (0.7 MiB/s with the faster model) on a 16-thread desktop CPU. By default at most 1 GiB of non-blank data per scan is analysed, which takes about 45 minutes.
- Classified is not recovered. JPEG, PDF, GIF and MP3 fragments are classified but never reassembled, because these formats have no checksums that could prove the result.
- Reassembled files are saved as `ml_reconstructed_…`, separate from conventional results.

Details and limits: [PROJECT_DOCUMENTATION.md, section 3.8](PROJECT_DOCUMENTATION.md). Models and license: [core/ml/models/README.md](core/ml/models/README.md).

---

## 📁 Project Structure

```
smart_autopsy/
├── PROJECT_DOCUMENTATION.md    # Detailed architecture & progress report
├── main.py                     # Application entry point & environment validation
├── requirements.txt            # Python dependencies
├── requirements-ml.txt         # Optional dependencies for ML fragment analysis
├── LICENSE                     # GNU General Public License, version 3
├── core/
│   ├── __init__.py             # Core package initializer
│   ├── safety.py               # Source/destination separation checks
│   ├── scanner.py              # Module 1: Physical drive discovery & raw sector streaming
│   ├── report.py               # PDF and JSON investigation reports
│   ├── audit.py                # Append-only investigation audit log
│   ├── diagnostics.py          # Explains problems found in a finished scan
│   ├── ownership.py            # Gives recovered files to the sudo user
│   ├── applog.py               # Runtime log file in the user's home
│   ├── version.py              # The application version
│   ├── parsers.py              # Module 2a: Finds where each file ends
│   ├── carver.py               # Module 2: File carving engine, signature matching & hashing
│   └── ml/                     # Optional ML fragment analysis and reconstruction
├── gui/
│   ├── __init__.py             # GUI package initializer
│   └── dashboard.py            # CustomTkinter dark-mode forensic dashboard
└── tests/                      # Unit and recovery tests
```

---

## License

Smart Autopsy is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It comes with no warranty. See [LICENSE](LICENSE).
