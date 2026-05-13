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

---

## What is collected

### Always collected
| Source | Detail |
|---|---|
| Windows Application log | Last 7 days, exported via `wevtutil qe` |
| Windows System log | Last 7 days |
| Windows Security log | Last 7 days (requires Admin) |
| PowerShell Operational log | Last 7 days |
| Microvellum install dir | All `*.log` and `*.txt` (recursive) |
| Microvellum AppData | `%APPDATA%\Microvellum\` — all `*.log`, `*.txt` |
| Microvellum ProgramData | `%PROGRAMDATA%\Microvellum\` — all `*.log`, `*.txt` |
| Microvellum Temp files | `%TEMP%\Microvellum*` |
| BricsCAD logs | `%APPDATA%\Bricsys\BricsCAD\**\*.log` and `*.txt` |
| CBS.log | `%SystemRoot%\Logs\CBS\CBS.log` |
| Temp logs | `%TEMP%\*.log` modified in last 7 days |
| WER reports | `%PROGRAMDATA%\Microsoft\Windows\WER\ReportArchive\` (recursive) |

### Optional (user-ticked checkboxes)
| Source | Warning |
|---|---|
| Windows Defender Operational log | ⚠ May substantially increase file size |
| Crash dump files (`%LOCALAPPDATA%\CrashDumps\`) | ⚠ May substantially increase file size |

### Generated reports (created by the tool)
| File | Contents |
|---|---|
| `system_info.txt` | Hostname, user, Windows version, RAM, CPU, uptime, installed software, detected AV/security products |
| `network_info.txt` | ipconfig, netstat, arp, route, firewall profiles, WLAN profiles, SMB client config |
| `collection_report.txt` | Per-source FOUND/NOT FOUND status, full file list with sizes, errors, ZIP summary |

---

## ZIP structure

```
INNERGY_Logs_HOSTNAME_2026-05-12_14-30.zip
├── system_info.txt
├── network_info.txt
├── collection_report.txt
├── event_logs/
│   ├── Application.txt
│   ├── System.txt
│   ├── Security.txt
│   ├── PowerShell.txt
│   └── Defender.txt          (if included)
├── microvellum/
│   ├── install_dir/
│   ├── appdata/
│   ├── programdata/
│   └── temp/
├── bricscad/
└── windows_diagnostic/
    ├── CBS.log
    ├── temp_logs/
    ├── crash_dumps/          (if included)
    └── wer_reports/
```

---

## UI overview

- **Header**: INNERGY logo image + "Log Collector" subtitle + `?` help button (top right)
- **Admin banner**: Green (admin) or red (non-admin, with re-launch button)
- **MV path field**: Auto-detected, Browse fallback
- **Optional checkboxes**: Defender logs, Crash dumps — each with ⚠ size warning
- **Collect Logs button**: Disabled if not admin
- **Progress bar**: Indeterminate while collection runs
- **Log pane**: Real-time scrollable status of each source
- **Success banner**: Green, shows full ZIP path on completion
- **Help popup (`?`)**: Scrollable text popup with overview and full source listing

---

## Assets embedded in source

All assets are base64-encoded directly into `innergy_log_collector.py` — no external files required at runtime:

| Asset | Variable | Use |
|---|---|---|
| INNERGY wordmark (white text on transparent) | `_LOGO_B64` | Header bar image |
| INNERGY icon PNG 64×64 | `_ICON_PNG_B64` | `iconphoto()` — window/taskbar icon |
| INNERGY icon ICO multi-size | `_ICON_ICO_B64` | `iconbitmap()` — Windows taskbar/title bar; also `--icon` for PyInstaller exe |

---

## Dependencies

| Package | Used for | Bundled in exe |
|---|---|---|
| `tkinter` | UI (stdlib) | Yes |
| `Pillow` | Logo/icon image rendering | Yes (via `--collect-all PIL`) |
| `scipy` | Icon background flood-fill (build-time only) | Not needed at runtime |

`scipy` is only used during the build step inside `deploy_InnergyLogCollector.py` to process the icon image. It is not imported by the application itself and is not bundled into the exe.

---

## Naming conventions

- Source: `innergy_log_collector.py`
- Deploy script: `deploy_InnergyLogCollector.py` (follows `deploy_[AppName].py` convention)
- Output exe: `INNERGY_Log_Collector.exe`
- ZIP output: `INNERGY_Logs_{HOSTNAME}_{YYYY-MM-DD_HH-MM}.zip`

---

## Known limitations / future improvements

- Event logs are exported as plain text via `wevtutil qe` — no `.evtx` binary export currently (can be added)
- No progress percentage — progress bar is indeterminate; a per-source count could be added
- No auto-upload — ZIP must be manually sent to support; an SFTP/upload step could be added
- No file size cap — very large log sources (Defender, crash dumps) are collected in full
- Tested on Windows 10/11; Server editions untested
