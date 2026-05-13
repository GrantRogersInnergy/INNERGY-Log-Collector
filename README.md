# INNERGY Log Collector

A standalone Windows diagnostic log collection tool built for INNERGY support workflows. Gathers logs from Microvellum, BricsCAD, Windows Event Logs, and system diagnostic sources, and packages them into a single timestamped ZIP file.

---

## Files

| File | Purpose |
|---|---|
| `innergy_log_collector.py` | Full application source — UI, collection logic, embedded assets |
| `deploy_InnergyLogCollector.py` | Self-contained one-click build script — run this to produce the `.exe` |
| `README.md` | This file |
| `PROMPT.md` | Onboarding prompt for future Claude sessions working on this project |

---

## Building the exe

**Requirements (Windows only):**
- Python 3.8+ with tkinter (default Python installer, ensure "tcl/tk and IDLE" is checked)
- Internet access on first run (to install PyInstaller, Pillow, scipy if not present)

**Steps:**
1. Copy `deploy_InnergyLogCollector.py` to any folder on a Windows machine
2. Double-click it (if `.py` opens with Python) — or run: `python deploy_InnergyLogCollector.py`
3. The script auto-installs all dependencies, builds the exe, and cleans up
4. Output: `dist\INNERGY_Log_Collector.exe` in the same folder

The deploy script is fully self-contained — `innergy_log_collector.py` is base64-embedded inside it. No other files are needed.

---

## Running the tool

- **Must be run as Administrator** — most event logs and system files require elevation
- If not elevated, the UI shows a red warning banner with a one-click re-launch button
- The Microvellum install path is auto-detected; Browse is available if detection fails
- ZIP is saved in the **same folder as the exe** (not Desktop)
- ZIP filename format: `INNERGY_Logs_{HOSTNAME}_{YYYY-MM-DD_HH-MM}.zip`