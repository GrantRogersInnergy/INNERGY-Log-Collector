# INNERGY Log Collector — Project Onboarding Prompt

Paste this entire file as your first message when starting a new Claude session to work on this project.

---

## Context

You are helping improve and maintain the **INNERGY Log Collector** — a standalone Windows diagnostic tool built for INNERGY support workflows. It is a single Python/Tkinter GUI application that collects logs from customer machines and packages them into a ZIP file for support analysis.

The project consists of two deliverable files:

- **`innergy_log_collector.py`** — the full application source (UI + collection logic + all embedded assets)
- **`deploy_InnergyLogCollector.py`** — a self-contained one-click build script that embeds the source as base64 and auto-builds the `.exe` via PyInstaller when run on Windows

Both files should be attached to this conversation.

---

## Critical architecture rules

**1. Single-file philosophy**
The application must remain a single Python file (`innergy_log_collector.py`). No external assets, no config files, no side-car files. Everything — logos, icons, help text, logic — lives in that one file.

**2. Self-contained deploy**
`deploy_InnergyLogCollector.py` must always have `innergy_log_collector.py` base64-embedded inside it as `_SOURCE_B64`. After ANY change to the source, the deploy script must be regenerated with the updated embed. Always verify the embed round-trips correctly (decode → compare bytes).

**3. Embed pattern**
Assets (logo PNG, icon PNG, icon ICO) are stored as module-level base64 string constants:
- `_LOGO_B64` — INNERGY wordmark PNG (white text, transparent bg), 280×61px, shown in header
- `_ICON_PNG_B64` — INNERGY icon PNG 64×64, transparent bg, used with `iconphoto()`
- `_ICON_ICO_B64` — INNERGY icon ICO multi-size (16/32/48/64/128/256), used with `iconbitmap()` and `--icon` PyInstaller flag

**4. Deploy script also embeds the ICO**
`deploy_InnergyLogCollector.py` has its own copy of `_ICON_ICO_B64` at the top level (separate from what's inside the source embed) so it can write the `.ico` to a temp path and pass `--icon {ico_path}` to PyInstaller — this makes the `.exe` file itself show the INNERGY icon in Windows Explorer and the taskbar.

**5. No test harness delivered**
Never include a test harness, test runner, or dev-only tooling in either deliverable file.

**6. Naming conventions**
- Source file: `innergy_log_collector.py`
- Deploy file: `deploy_InnergyLogCollector.py` (follows `deploy_[AppName].py` convention)
- Output exe: `INNERGY_Log_Collector.exe`
- ZIP output: `INNERGY_Logs_{HOSTNAME}_{YYYY-MM-DD_HH-MM}.zip`

---

## Brand / UI rules

**Colours**
```python
C_DARK   = "#333345"   # Primary dark background
C_ORANGE = "#F95411"   # Accent — buttons, highlights, progress bar
C_WHITE  = "#FFFFFF"
C_LIGHT  = "#F5F5F7"   # Secondary bg
C_GREEN  = "#2ECC71"   # Success
C_RED    = "#E74C3C"   # Error
```

**Fonts**
- UI: `Segoe UI` (Windows native, crisp)
- Log pane: `Consolas` (monospace)
- Arial is the fallback only

**UI structure (top to bottom)**
1. Dark header bar — INNERGY logo image (left) + "Log Collector" subtitle + `?` help button (top right)
2. Orange 3px accent line
3. Body (padx=16, pady=12):
   - Admin status banner (green framed if admin, red framed with re-launch button if not)
   - Separator line
   - Microvellum path field + Browse button
   - Separator line
   - Optional log sources label + two checkboxes (Defender, Crash dumps) each with amber ⚠ warning
   - Separator line
   - Collect Logs button (orange, disabled+grey if not admin)
   - Indeterminate progress bar
   - Collection log label + scrollable dark Consolas text pane
   - Success banner (hidden until done, green bg, shows ZIP path)

**Admin handling**
- Check `ctypes.windll.shell32.IsUserAnAdmin()` on launch
- Non-admin: red banner, "✘ Administrator access required", explanation text, orange re-launch button using `ShellExecuteW` with `runas` verb
- Admin: green banner, "✔ Running as Administrator — full log collection enabled."
- Collect button disabled (grey) when not admin

---

## What the app collects

### Always collected (event logs — last 7 days via `wevtutil qe /f:text`)
- Application, System, Security, PowerShell/Operational

### Optional (user checkboxes, both warn of large file size)
- Windows Defender Operational log
- Crash dumps (`%LOCALAPPDATA%\CrashDumps\`)

### Always collected (file copies)
- Microvellum install dir `*.log` / `*.txt` (recursive)
- `%APPDATA%\Microvellum\` — `*.log` / `*.txt` (recursive)
- `%PROGRAMDATA%\Microvellum\` — `*.log` / `*.txt` (recursive)
- `%TEMP%\Microvellum*`
- BricsCAD: `%APPDATA%\Bricsys\BricsCAD\**\*.log` / `*.txt`
- `%SystemRoot%\Logs\CBS\CBS.log`
- `%TEMP%\*.log` modified in last 7 days
- WER: `%PROGRAMDATA%\Microsoft\Windows\WER\ReportArchive\` (recursive)

### Generated files (created by tool, included in ZIP root)
- `system_info.txt` — hostname, user, Windows version, RAM, CPU, uptime, installed software (Microvellum, BricsCAD, Huntress, .NET, Visual C++, Defender), detected AV/security products (23 vendors checked against installed programs, services, and processes)
- `network_info.txt` — ipconfig /all, netstat -ano, arp -a, route print, netsh advfirewall, nslookup, WLAN profiles, active adapters (MAC/IP/gateway/DNS), SMB client config
- `collection_report.txt` — per-source FOUND/NOT FOUND, full file list with sizes, errors, ZIP summary

---

## ZIP output
- Saved **next to the running exe** (uses `sys.executable` path when frozen)
- Filename: `INNERGY_Logs_{socket.gethostname()}_{YYYY-MM-DD_HH-MM}.zip`
- Internal structure: `event_logs/`, `microvellum/`, `bricscad/`, `windows_diagnostic/`, plus three generated txt files in root

---

## Help popup (`?` button)
- Opens a `tk.Toplevel` modal
- Contains a styled read-only `tk.Text` widget with named tags (not a canvas+frame, which has sizing issues)
- Sections: Overview paragraph, then "What is collected" grouped by source with bullet points
- Tags: `h1` (orange bold), `divider` (orange line), `body`, `grp` (dark bg group header), `bullet`, `sep`
- Resizable, mousewheel scrolling, Close button at bottom

---

## Collection threading model
- `LogCollector` class runs in a `daemon=True` thread
- UI updates via `self.after(0, ...)` callbacks — never direct widget writes from worker thread
- All file/subprocess ops wrapped in try/except — never crashes, always produces a ZIP
- `done_fn(zip_path, error)` callback signals completion

---

## Deploy script internals
The deploy script (`deploy_InnergyLogCollector.py`):
1. Checks Windows, Python 3.8+, tkinter
2. Auto-installs: `pyinstaller`, `Pillow`, `scipy`
3. Decodes `_SOURCE_B64` → writes `innergy_log_collector.py` to a temp dir
4. Decodes `_ICON_ICO_B64` → writes `innergy.ico` to the temp dir
5. Runs PyInstaller with: `--onefile --noconsole --name INNERGY_Log_Collector --icon {ico_path} --hidden-import PIL --hidden-import PIL.Image --hidden-import PIL.ImageTk --collect-all PIL`
6. Cleans up `build/`, `.spec`, temp dir — leaves only `dist\INNERGY_Log_Collector.exe`
7. Pauses with `input("Press Enter to close...")` on Windows

**After any source change**, regenerate the deploy script by:
1. Re-encoding the updated source as base64
2. Chunking to 88-char lines
3. Rebuilding the full deploy script with the new `_SOURCE_B64` block
4. Verifying the round-trip (decode → compare to original bytes)
5. Validating syntax with `ast.parse()` and `warnings` — must have zero warnings

---

## Runtime dependencies (bundled in exe by PyInstaller)
- `tkinter` (stdlib)
- `Pillow` (logo/icon rendering)

`scipy` is used only during image processing at build time in the deploy script. It is not imported by the application and is not bundled.

---

## Known issues / future ideas
- Event logs are plain text only — `.evtx` binary export could be added with a second `wevtutil epl` call
- Progress bar is indeterminate — could show per-source count
- No auto-upload — ZIP must be manually sent; SFTP/signed URL upload could be added
- No file size cap — large sources (Defender, crash dumps) collected in full
- Tested Windows 10/11; Server editions untested
- Window is `resizable(False, False)` — could be made resizable with the log pane expanding

---

## How to make changes

1. Start by asking Claude to read and understand both attached files
2. Describe the change you want
3. Claude will edit `innergy_log_collector.py` directly using str_replace
4. After source changes, Claude will rebuild `deploy_InnergyLogCollector.py` with the updated embed
5. Claude will validate syntax (`ast.parse` + warnings check) before delivering files
6. Always verify the embed round-trip (decoded bytes == original source bytes)
