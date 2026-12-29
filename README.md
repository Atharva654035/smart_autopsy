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

## 📁 Project Structure

```
smart_autopsy/
├── PROJECT_DOCUMENTATION.md    # Detailed architecture & progress report
├── main.py                     # Application entry point & environment validation
├── requirements.txt            # Python dependencies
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
│   └── carver.py               # Module 2: File carving engine, signature matching & hashing
├── gui/
│   ├── __init__.py             # GUI package initializer
│   └── dashboard.py            # CustomTkinter dark-mode forensic dashboard
└── tests/                      # Unit and recovery tests
```

---

## License

Smart Autopsy is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It comes with no warranty. See [LICENSE](LICENSE).
