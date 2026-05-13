"""
INNERGY Log Collector
Collects diagnostic logs from a Windows machine and packages them into a ZIP.
Requires: Python 3.8+, tkinter (stdlib), Windows OS at runtime.
Build: pyinstaller --onefile --noconsole --name "INNERGY_Log_Collector" innergy_log_collector.py
"""

import ctypes
import datetime
import glob
import io
import logging
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import traceback
import zipfile
import tkinter as tk
from tkinter import filedialog, ttk

# ---------------------------------------------------------------------------
# Brand colours
# ---------------------------------------------------------------------------
C_DARK   = "#333345"
C_ORANGE = "#F95411"
C_WHITE  = "#FFFFFF"
C_LIGHT  = "#F5F5F7"
C_GREEN  = "#2ECC71"
C_RED    = "#E74C3C"

# ---------------------------------------------------------------------------
# Debug logger — writes to INNERGY_Log_Collector_DEBUG.log next to exe
# ---------------------------------------------------------------------------

def _get_exe_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def _setup_logger() -> logging.Logger:
    log_path = os.path.join(_get_exe_dir(), "INNERGY_Log_Collector_DEBUG.log")
    logger = logging.getLogger("innergy")
    logger.setLevel(logging.DEBUG)
    if logger.handlers:
        return logger  # already set up (guard against re-init)
    fh = logging.FileHandler(log_path, encoding="utf-8", mode="w")
    fh.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    logger.info("=" * 70)
    logger.info("INNERGY Log Collector — session start")
    logger.info(f"Exe / script : {sys.executable}")
    logger.info(f"Frozen       : {getattr(sys, 'frozen', False)}")
    logger.info(f"Python       : {sys.version}")
    logger.info(f"Platform     : {platform.platform()}")
    logger.info(f"Hostname     : {socket.gethostname()}")
    logger.info(f"User         : {os.environ.get('USERNAME', os.environ.get('USER', '?'))}")
    logger.info(f"Log file     : {log_path}")
    logger.info("=" * 70)
    return logger


LOG = _setup_logger()


# ---------------------------------------------------------------------------
# Admin helpers
# ---------------------------------------------------------------------------

def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin():
    """Re-launch this process with runas (UAC elevation)."""
    try:
        exe = sys.executable if not getattr(sys, "frozen", False) else sys.executable
        params = " ".join(f'"{a}"' for a in sys.argv)
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, None, 1
        )
    except Exception as exc:
        pass
    sys.exit(0)


# ---------------------------------------------------------------------------
# MV path detection
# ---------------------------------------------------------------------------

MV_CANDIDATES = [
    r"C:\Program Files\Microvellum",
    r"C:\Program Files (x86)\Microvellum",
    r"C:\Microvellum",
    r"C:\MV",
]


def detect_mv_path() -> str:
    for p in MV_CANDIDATES:
        if os.path.isdir(p):
            return p
    return ""


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def run_cmd(args: list, timeout: int = 60) -> str:
    """Run a subprocess and return stdout+stderr as a string.

    Hardened against third-party DLL injection (e.g. Nahimic audio, Tobii) that
    hooks stdout/stderr pipe handles on spawned child processes:

    - DETACHED_PROCESS + CREATE_NEW_PROCESS_GROUP: breaks the hook chain so the
      child is not in our process group and injected DLLs have no parent handles
      to latch onto.
    - close_fds=True: ensures no inherited handles leak into the child.
    - startupinfo with STARTF_USESTDHANDLES: gives the child its own fresh pipe
      handles rather than inheriting ours, so injected code targeting handle
      inheritance finds nothing to hook.
    - Popen + communicate() rather than run(capture_output=True): drains pipes
      concurrently so large outputs cannot deadlock before the timeout fires.
    """
    cmd_str = " ".join(str(a) for a in args)
    LOG.debug(f"CMD: {cmd_str}")
    try:
        if sys.platform == "win32":
            flags = (
                subprocess.CREATE_NO_WINDOW
                | subprocess.DETACHED_PROCESS
                | subprocess.CREATE_NEW_PROCESS_GROUP
            )
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESTDHANDLES
        else:
            flags = 0
            si = None

        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            close_fds=True,
            creationflags=flags,
            startupinfo=si,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            LOG.warning(f"CMD timed out after {timeout}s: {cmd_str[:120]}")
        output = (stdout or "") + (stderr or "")
        LOG.debug(f"CMD exit={proc.returncode} output_len={len(output)} :: {cmd_str[:80]}")
        if proc.returncode not in (0, None):
            LOG.warning(f"CMD non-zero exit {proc.returncode}: {cmd_str[:120]}")
        return output
    except Exception as exc:
        LOG.error(f"CMD exception: {cmd_str[:120]} -> {exc}\n{traceback.format_exc()}")
        return f"[ERROR running {args[0]}: {exc}]"


def run_ps(command: str, timeout: int = 60) -> str:
    """Run a PowerShell command via a temp .ps1 file redirecting output to a
    temp .txt file.

    Why file-based rather than -Command or -EncodedCommand:
    Third-party DLL injectors (Nahimic audio, Tobii, some AV products) hook the
    stdout/stderr pipe handles of child processes at spawn time.  When powershell
    is launched with -Command or -EncodedCommand the injected code intercepts the
    pipe before any output is written, causing silent exit=1 with 0 bytes.

    Writing the command to a .ps1 and redirecting output inside the script with
    "*>>" means PowerShell opens its own file handle for output — there is no
    inherited pipe handle for the injector to latch onto.  We then read the
    result file directly after the process exits, completely bypassing the hook.
    """
    import tempfile as _tmp, os as _os
    LOG.debug(f"PS: {command[:120]}")
    tmp_dir = _tmp.gettempdir()
    # Fixed names so stale files from a crashed run are overwritten cleanly
    script_path = _os.path.join(tmp_dir, "_innergy_ps_run.ps1")
    output_path = _os.path.join(tmp_dir, "_innergy_ps_out.txt")
    try:
        # Write script: redirect all streams to the output file
        script = "try {\n" + command + "\n} catch { $_.Exception.Message } *>> '" + output_path + "'\n"
        with open(script_path, "w", encoding="utf-8") as fh:
            fh.write(script)
        # Clear any previous output file
        if _os.path.exists(output_path):
            _os.remove(output_path)
        # Run with -File: no pipe inheritance, no encoded arg, no hook surface
        run_cmd(
            ["powershell", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", script_path],
            timeout=timeout,
        )
        # Read result from file
        if _os.path.exists(output_path):
            with open(output_path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        return ""
    except Exception as exc:
        LOG.error(f"run_ps file-based failed: {exc}\n" + traceback.format_exc())
        return f"[PS ERROR: {exc}]"
    finally:
        for p in (script_path, output_path):
            try:
                if _os.path.exists(p):
                    _os.remove(p)
            except Exception:
                pass


def format_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def expand(path: str) -> str:
    return os.path.expandvars(os.path.expanduser(path))


# ---------------------------------------------------------------------------
# Collection logic
# ---------------------------------------------------------------------------

class LogCollector:
    """Does the actual work; calls back into the UI via `log_fn`."""

    def __init__(self, mv_path: str, include_defender: bool, include_crash_dumps: bool, log_fn, done_fn):
        self.mv_path = mv_path
        self.include_defender = include_defender
        self.include_crash_dumps = include_crash_dumps
        self._ui_log = log_fn      # sends text to the UI scroll box
        self.done = done_fn        # done_fn(zip_path | None, error_str | None)

        self.errors: list[str] = []
        self.report_lines: list[str] = []
        self.all_files: list[tuple[str, str, int]] = []  # (src_path, arc_name, size)

        ts       = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
        hostname = socket.gethostname()
        # Save ZIP next to the running exe (frozen) or script (dev)
        if getattr(sys, "frozen", False):
            exe_dir = os.path.dirname(sys.executable)
        else:
            exe_dir = os.path.dirname(os.path.abspath(__file__))
        self.zip_name = f"INNERGY_Logs_{hostname}_{ts}.zip"
        self.zip_path = os.path.join(exe_dir, self.zip_name)
        self.tmp_dir  = tempfile.mkdtemp(prefix="innergy_logs_")

        LOG.info(f"LogCollector init: mv_path={mv_path!r} defender={include_defender} "
                 f"crash_dumps={include_crash_dumps}")
        LOG.info(f"ZIP target: {self.zip_path}")
        LOG.info(f"Temp dir  : {self.tmp_dir}")

    def log(self, msg: str):
        """Log to both the UI scroll box and the debug file."""
        LOG.info(msg.rstrip())
        self._ui_log(msg)

    # ------------------------------------------------------------------
    # Entry point (called in a thread)
    # ------------------------------------------------------------------

    def run(self):
        LOG.info("Collection thread started")
        try:
            self._collect()
            self._write_generated_files()
            self._build_zip()
            LOG.info(f"Collection complete. ZIP: {self.zip_path}")
            self.done(self.zip_path, None)
        except Exception as exc:
            LOG.error(f"FATAL exception in run():\n{traceback.format_exc()}")
            self.done(None, str(exc))
        finally:
            try:
                shutil.rmtree(self.tmp_dir, ignore_errors=True)
                LOG.info("Temp dir cleaned up")
            except Exception as e:
                LOG.warning(f"Temp dir cleanup failed: {e}")
            LOG.info("Collection thread finished")
            # Flush all log handlers so nothing is lost if app exits
            for h in LOG.handlers:
                h.flush()

    # ------------------------------------------------------------------
    # Main collection
    # ------------------------------------------------------------------

    def _collect(self):
        self._collect_event_logs()
        self._collect_mv_logs()
        self._collect_bricscad_logs()
        self._collect_windows_diagnostic()

    # --- Event logs ---

    def _collect_event_logs(self):
        seven_days_ago = (
            datetime.datetime.utcnow() - datetime.timedelta(days=7)
        ).strftime("%Y-%m-%dT%H:%M:%S")

        channels = [
            ("Application",                        "Application.txt"),
            ("System",                             "System.txt"),
            ("Security",                           "Security.txt"),
            ("Microsoft-Windows-PowerShell/Operational", "PowerShell.txt"),
        ]
        if self.include_defender:
            channels.append(
                ("Microsoft-Windows-Windows Defender/Operational", "Defender.txt")
            )

        for channel, fname in channels:
            self.log(f"  Event log: {channel}")
            LOG.info(f"Event log: channel={channel!r} -> {fname}")
            out_txt = os.path.join(self.tmp_dir, "event_logs", fname)
            os.makedirs(os.path.dirname(out_txt), exist_ok=True)
            try:
                query = f"*[System[TimeCreated[@SystemTime>='{seven_days_ago}']]]"
                result = run_cmd(
                    ["wevtutil", "qe", channel,
                     f"/q:{query}",
                     "/f:text",
                     "/rd:true"],
                    timeout=120,
                )
                with open(out_txt, "w", encoding="utf-8", errors="replace") as fh:
                    fh.write(result)
                size = os.path.getsize(out_txt)
                arc = f"event_logs/{fname}"
                self.all_files.append((out_txt, arc, size))
                self._report_found(channel, 1, size)
                LOG.info(f"  event log OK: {size:,}B -> {arc}")
            except Exception as exc:
                msg = f"Event log {channel}: {exc}"
                self.errors.append(msg)
                self._report_error(channel, msg)
                LOG.error(f"  event log FAILED {channel}: {exc}\n{traceback.format_exc()}")

    # --- Microvellum logs ---

    def _collect_mv_logs(self):
        sources = []
        if self.mv_path and os.path.isdir(self.mv_path):
            sources.append((self.mv_path, "microvellum/install_dir"))
        else:
            self._report_not_found("MV install dir", self.mv_path or "(not set)")

        appdata_mv = expand("%APPDATA%\\Microvellum")
        progdata_mv = expand("%PROGRAMDATA%\\Microvellum")
        sources.append((appdata_mv,  "microvellum/appdata"))
        sources.append((progdata_mv, "microvellum/programdata"))

        for base, arc_prefix in sources:
            self._collect_glob_files(base, ["*.log", "*.txt"], arc_prefix, label=arc_prefix)

        # Temp MV files
        temp_dir = expand("%TEMP%")
        pattern = os.path.join(temp_dir, "Microvellum*")
        matches = glob.glob(pattern)
        added = 0
        total_size = 0
        for m in matches:
            if os.path.isfile(m):
                size = os.path.getsize(m)
                arc  = f"microvellum/temp/{os.path.basename(m)}"
                self.all_files.append((m, arc, size))
                added += 1
                total_size += size
        if added:
            self._report_found("MV Temp files", added, total_size)
        else:
            self._report_not_found("MV Temp files", pattern)

    # --- BricsCAD logs ---

    def _collect_bricscad_logs(self):
        base = expand("%APPDATA%\\Bricsys\\BricsCAD")
        self._collect_glob_files(base, ["*.log", "*.txt"], "bricscad", label="BricsCAD logs", recursive=True)

    # --- Windows diagnostic ---

    def _collect_windows_diagnostic(self):
        seven_days_sec = 7 * 86400
        cutoff = datetime.datetime.now().timestamp() - seven_days_sec

        # CBS.log
        cbs = expand("%SystemRoot%\\Logs\\CBS\\CBS.log")
        if os.path.isfile(cbs):
            size = os.path.getsize(cbs)
            self.all_files.append((cbs, "windows_diagnostic/CBS.log", size))
            self._report_found("CBS.log", 1, size)
        else:
            self._report_not_found("CBS.log", cbs)

        # %TEMP%\*.log (last 7 days)
        temp_dir = expand("%TEMP%")
        added = 0
        total_size = 0
        for f in glob.glob(os.path.join(temp_dir, "*.log")):
            try:
                if os.path.getmtime(f) >= cutoff:
                    size = os.path.getsize(f)
                    self.all_files.append((f, f"windows_diagnostic/temp_logs/{os.path.basename(f)}", size))
                    added += 1
                    total_size += size
            except Exception:
                pass
        if added:
            self._report_found("TEMP *.log (7d)", added, total_size)
        else:
            self._report_not_found("TEMP *.log (7d)", os.path.join(temp_dir, "*.log"))

        # CrashDumps (optional)
        if self.include_crash_dumps:
            crash = expand("%LOCALAPPDATA%\\CrashDumps")
            self._collect_dir(crash, "windows_diagnostic/crash_dumps", label="CrashDumps")
        else:
            self._report_not_found("CrashDumps", "(skipped — not selected)")

        # WER
        wer = expand("%PROGRAMDATA%\\Microsoft\\Windows\\WER\\ReportArchive")
        self._collect_dir(wer, "windows_diagnostic/wer_reports", label="WER ReportArchive")

    # ------------------------------------------------------------------
    # Helpers for file collection
    # ------------------------------------------------------------------

    def _collect_glob_files(self, base: str, patterns: list, arc_prefix: str,
                             label: str = "", recursive: bool = True):
        LOG.info(f"glob_files: label={label!r} base={base!r} patterns={patterns}")
        if not os.path.isdir(base):
            LOG.info(f"  base dir not found: {base!r}")
            self._report_not_found(label or base, base)
            return
        added = 0
        total_size = 0
        for pat in patterns:
            search = os.path.join(base, "**", pat) if recursive else os.path.join(base, pat)
            LOG.debug(f"  glob pattern: {search!r}")
            for f in glob.glob(search, recursive=recursive):
                if os.path.isfile(f):
                    try:
                        size = os.path.getsize(f)
                        rel  = os.path.relpath(f, base)
                        arc  = f"{arc_prefix}/{rel}".replace("\\", "/")
                        self.all_files.append((f, arc, size))
                        added += 1
                        total_size += size
                        LOG.debug(f"  + {f} ({size:,}B)")
                    except Exception as exc:
                        LOG.error(f"  FAILED adding {f}: {exc}\n{traceback.format_exc()}")
        if added:
            self._report_found(label or base, added, total_size)
        else:
            self._report_not_found(label or base, base)

    def _collect_dir(self, base: str, arc_prefix: str, label: str = ""):
        LOG.info(f"collect_dir: label={label!r} base={base!r}")
        if not os.path.isdir(base):
            LOG.info(f"  dir not found: {base!r}")
            self._report_not_found(label or base, base)
            return
        added = 0
        total_size = 0
        for root, _, files in os.walk(base):
            for fn in files:
                full = os.path.join(root, fn)
                try:
                    size = os.path.getsize(full)
                    rel  = os.path.relpath(full, base)
                    arc  = f"{arc_prefix}/{rel}".replace("\\", "/")
                    self.all_files.append((full, arc, size))
                    added += 1
                    total_size += size
                    LOG.debug(f"  + {full} ({size:,}B)")
                except Exception as exc:
                    LOG.error(f"  FAILED adding {full}: {exc}\n{traceback.format_exc()}")
        if added:
            self._report_found(label or base, added, total_size)
        else:
            self._report_not_found(label or base, base)

    # ------------------------------------------------------------------
    # Generated files
    # ------------------------------------------------------------------

    def _write_generated_files(self):
        self.log("  Generating system_info.txt …")
        si_path = os.path.join(self.tmp_dir, "system_info.txt")
        with open(si_path, "w", encoding="utf-8") as fh:
            fh.write(self._build_system_info())
        self.all_files.append((si_path, "system_info.txt", os.path.getsize(si_path)))

        self.log("  Generating network_info.txt …")
        ni_path = os.path.join(self.tmp_dir, "network_info.txt")
        with open(ni_path, "w", encoding="utf-8") as fh:
            fh.write(self._build_network_info())
        self.all_files.append((ni_path, "network_info.txt", os.path.getsize(ni_path)))

        # collection_report generated last
        self.log("  Generating collection_report.txt …")
        cr_path = os.path.join(self.tmp_dir, "collection_report.txt")
        with open(cr_path, "w", encoding="utf-8") as fh:
            fh.write(self._build_collection_report())
        self.all_files.append((cr_path, "collection_report.txt", os.path.getsize(cr_path)))

    def _build_system_info(self) -> str:
        """Build system_info.txt — each section wrapped independently so one
        slow/blocked query never hangs or crashes the whole collection."""

        def ps(cmd, timeout=20):
            LOG.info(f"system_info PS (timeout={timeout}s): {cmd[:80]}")
            result = run_ps(cmd, timeout=timeout)
            LOG.info(f"  -> {len(result)} chars returned")
            return result

        def cmd(args, timeout=15):
            LOG.info(f"system_info CMD: {args}")
            return run_cmd(args, timeout=timeout)

        def section(title, fn):
            lines.append(f"--- {title} ---")
            try:
                lines.append(fn())
            except Exception as exc:
                err = f"[FAILED: {exc}]"
                LOG.error(f"system_info section {title!r} failed: {exc}\n{traceback.format_exc()}")
                lines.append(err)
            lines.append("")

        lines = []
        lines.append("=" * 60)
        lines.append("INNERGY Log Collector — System Information")
        lines.append("=" * 60)
        lines.append(f"Hostname        : {socket.gethostname()}")
        lines.append(f"Current user    : {os.environ.get('USERNAME', os.environ.get('USER', 'unknown'))}")
        lines.append(f"Collection time : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        section("Windows Version", lambda: (
            cmd(["cmd", "/c", "ver"]).strip() + "\n" +
            ps("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').BuildLabEx")
        ))

        section("Hardware", lambda: "\n".join([
            ps("Get-CimInstance Win32_ComputerSystem | Select-Object -ExpandProperty TotalPhysicalMemory "
               "| ForEach-Object { [math]::Round($_/1GB,2).ToString() + ' GB RAM' }"),
            ps("(Get-CimInstance Win32_Processor).Name"),
            # Uptime — semicolons safe with -EncodedCommand
            ps("$b=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; "
               "$u=[datetime]::Now - $b; "
               "'Uptime: ' + $u.Days + 'd ' + $u.Hours + 'h ' + $u.Minutes + 'm'"),
        ]))

        # Installed software — ForEach-Object string builder: no PS formatter,
        # no buffering, output streams immediately line by line.
        section("Relevant Installed Software", lambda: ps(
            "$paths = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
            "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';"
            "$pat = 'Microvellum|BricsCAD|Huntress|\\.NET|Visual C\\+\\+|Windows Defender';"
            "Get-ItemProperty $paths -ErrorAction SilentlyContinue "
            "| Where-Object { $_.DisplayName -match $pat } "
            "| Sort-Object DisplayName "
            "| ForEach-Object { $_.DisplayName + '  ' + $_.DisplayVersion }",
            timeout=25,
        ))

        av_pat = ("Huntress|CrowdStrike|SentinelOne|Carbon Black|Malwarebytes|Sophos|ESET|"
                  "Kaspersky|Trend Micro|Symantec|Norton|McAfee|Webroot|Cylance|Bitdefender|"
                  "Avast|AVG|Windows Defender|ZoneAlarm|Comodo|GlassWire|Fortinet|Cisco AMP")

        section("Detected AV (installed programs)", lambda: ps(
            f"$paths = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
            f"'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';"
            f"Get-ItemProperty $paths -ErrorAction SilentlyContinue "
            f"| Where-Object {{ $_.DisplayName -match '{av_pat}' }} "
            f"| ForEach-Object {{ $_.DisplayName + '  ' + $_.DisplayVersion }}",
            timeout=25,
        ))

        section("Detected AV (running services)", lambda: ps(
            f"Get-Service -ErrorAction SilentlyContinue "
            f"| Where-Object {{ $_.DisplayName -match '{av_pat}' }} "
            f"| ForEach-Object {{ $_.Status.ToString() + '  ' + $_.DisplayName }}",
            timeout=20,
        ))

        section("Detected AV (running processes)", lambda: ps(
            f"Get-Process -ErrorAction SilentlyContinue "
            f"| Where-Object {{ $_.Name -match '{av_pat}' }} "
            f"| ForEach-Object {{ $_.Id.ToString() + '  ' + $_.Name + '  ' + $_.Path }}",
            timeout=20,
        ))

        return "\n".join(lines)

    def _build_network_info(self) -> str:
        """Build network_info.txt — each command isolated so one timeout
        never blocks the rest."""

        def safe_cmd(label, args, timeout=20):
            lines.append(f"--- {label} ---")
            LOG.info(f"network_info CMD: {label}")
            try:
                lines.append(run_cmd(args, timeout=timeout))
            except Exception as exc:
                LOG.error(f"network_info {label} failed: {exc}")
                lines.append(f"[FAILED: {exc}]")
            lines.append("")

        def safe_ps(label, cmd, timeout=20):
            lines.append(f"--- {label} ---")
            LOG.info(f"network_info PS: {label}")
            try:
                lines.append(run_ps(cmd, timeout=timeout))
            except Exception as exc:
                LOG.error(f"network_info {label} failed: {exc}")
                lines.append(f"[FAILED: {exc}]")
            lines.append("")

        lines = []
        lines.append("=" * 60)
        lines.append("INNERGY Log Collector — Network Information")
        lines.append("=" * 60)
        lines.append("")

        safe_cmd("ipconfig /all",     ["cmd", "/c", "ipconfig /all"])
        safe_cmd("netstat -ano",      ["cmd", "/c", "netstat -ano"], timeout=30)
        safe_cmd("arp -a",            ["cmd", "/c", "arp -a"])
        safe_cmd("route print",       ["cmd", "/c", "route print"])
        safe_cmd("netsh advfirewall", ["netsh", "advfirewall", "show", "allprofiles"])
        safe_cmd("nslookup",          ["nslookup", socket.gethostname()], timeout=15)
        safe_cmd("netsh wlan",        ["netsh", "wlan", "show", "profiles"], timeout=15)

        safe_ps("Active Network Adapters",
            "Get-NetAdapter -ErrorAction SilentlyContinue "
            "| Where-Object {$_.Status -eq 'Up'} | ForEach-Object { "
            "$a = $_; "
            "$ip = Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; "
            "$gw = (Get-NetRoute -InterfaceIndex $a.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).NextHop; "
            "$dns = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses; "
            "[PSCustomObject]@{Name=$a.Name; MAC=$a.MacAddress; IP=$ip.IPAddress; Gateway=$gw; DNS=($dns -join ', ')} "
            "} | Format-List")

        safe_ps("SMB Client Configuration",
            "Get-SmbClientConfiguration -ErrorAction SilentlyContinue | Format-List *")

        return "\n".join(lines)

    def _build_collection_report(self) -> str:
        lines = []
        lines.append("=" * 60)
        lines.append("INNERGY Log Collector — Collection Report")
        lines.append("=" * 60)
        lines.append(f"Date/time  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Hostname   : {socket.gethostname()}")
        lines.append(f"User       : {os.environ.get('USERNAME', '')}")
        lines.append("")

        lines.append("--- Source Status ---")
        for r in self.report_lines:
            lines.append(r)
        lines.append("")

        lines.append("--- Files Added to ZIP ---")
        total_size = 0
        for src, arc, size in self.all_files:
            lines.append(f"  {arc}  [{format_size(size)}]  <- {src}")
            total_size += size
        lines.append("")
        lines.append(f"Total files : {len(self.all_files)}")
        lines.append(f"Total size  : {format_size(total_size)} (uncompressed)")
        lines.append("")

        if self.errors:
            lines.append("--- Errors ---")
            for e in self.errors:
                lines.append(f"  ERROR: {e}")
        else:
            lines.append("No errors encountered.")
        lines.append("")
        lines.append(f"Output ZIP : {self.zip_name}")
        return "\n".join(lines)

    def _report_found(self, label: str, count: int, size: int):
        msg = f"  FOUND     {label}: {count} file(s), {format_size(size)}"
        self.log(msg)
        self.report_lines.append(msg)

    def _report_not_found(self, label: str, path: str):
        msg = f"  NOT FOUND {label}: {path}"
        self.log(msg)
        self.report_lines.append(msg)

    def _report_error(self, label: str, err: str):
        msg = f"  ERROR     {label}: {err}"
        LOG.error(msg)
        self._ui_log(msg)
        self.report_lines.append(msg)

    # ------------------------------------------------------------------
    # Build ZIP
    # ------------------------------------------------------------------

    def _build_zip(self):
        self.log(f"  Building ZIP: {self.zip_path}")
        LOG.info(f"ZIP: writing {len(self.all_files)} files to {self.zip_path!r}")
        with zipfile.ZipFile(self.zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for file_src, arc, size in self.all_files:
                try:
                    zf.write(file_src, arc)
                    LOG.debug(f"  ZIP + {arc}")
                except Exception as exc:
                    err = f"ZIP add {file_src}: {exc}"
                    self.errors.append(err)
                    LOG.error(f"  ZIP FAILED {file_src}: {exc}\n{traceback.format_exc()}")
        zip_size = os.path.getsize(self.zip_path)
        self.log(f"  ZIP complete: {format_size(zip_size)} compressed.")
        LOG.info(f"ZIP complete: {zip_size:,} bytes compressed")


# ---------------------------------------------------------------------------
# Tkinter UI
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Embedded logo (base64-encoded PNG, 320x70)
# ---------------------------------------------------------------------------
_LOGO_B64 = (
    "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"
    "Mdui4vMAAAAASUVORK5CYII="
)

_ICON_ICO_B64 = (
    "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"
)

_ICON_PNG_B64 = (
    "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"
    "zv/83/V3XP8JDq41oQajgYgAAAAASUVORK5CYII="
)

FONT       = "Segoe UI"
FONT_MONO  = "Consolas"

# ---------------------------------------------------------------------------
# Help / About content
# ---------------------------------------------------------------------------
HELP_OVERVIEW = """INNERGY Log Collector gathers diagnostic information from a Windows machine and packages it into a single ZIP file, saved in the same folder as the application.

It is designed to be run by INNERGY support technicians or end users under the guidance of INNERGY support staff. The collected package can be sent to support for analysis of software crashes, configuration issues, network problems, or installation faults related to Microvellum, BricsCAD, or the Windows environment.

Run as Administrator for the most complete collection — some event logs (Security, Defender) and system files require elevated privileges to read."""

HELP_SOURCES = [
    ("Windows Event Logs (last 7 days)", [
        "Application log — all entries from the past 7 days",
        "System log — all entries from the past 7 days",
        "Security log — all entries from the past 7 days (requires Admin)",
        "PowerShell Operational log — script execution history",
        "Windows Defender Operational log — optional, tick to include",
    ]),
    ("Microvellum Logs", [
        "All *.log and *.txt files in the Microvellum install directory (recursive)",
        "All *.log and *.txt files in %APPDATA%\\Microvellum\\ (recursive)",
        "All *.log and *.txt files in %PROGRAMDATA%\\Microvellum\\ (recursive)",
        "Files matching %TEMP%\\Microvellum* (temp session files)",
    ]),
    ("BricsCAD Logs", [
        "All *.log and *.txt files under %APPDATA%\\Bricsys\\BricsCAD\\ (all versions, recursive)",
    ]),
    ("Windows Diagnostic Files", [
        "%SystemRoot%\\Logs\\CBS\\CBS.log — Windows component store log",
        "%TEMP%\\*.log — temp log files modified in the last 7 days",
        "%LOCALAPPDATA%\\CrashDumps\\ — application crash dump files (optional, tick to include)",
        "%PROGRAMDATA%\\Microsoft\\Windows\\WER\\ReportArchive\\ — Windows Error Reporting archives",
    ]),
    ("Generated Reports (created by this tool)", [
        "system_info.txt — hostname, user, Windows version, RAM, CPU, uptime, installed software, detected AV/security products",
        "network_info.txt — ipconfig, netstat, arp, route, firewall profiles, WLAN, SMB client config",
        "collection_report.txt — full summary of every source attempted with FOUND/NOT FOUND status, file list, sizes, and any errors",
    ]),
]

# ---------------------------------------------------------------------------
# Tkinter UI
# ---------------------------------------------------------------------------

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("INNERGY Log Collector")
        self.resizable(False, False)
        self.configure(bg=C_DARK)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        self._admin             = is_admin()
        self._mv_path           = tk.StringVar(value=detect_mv_path())
        self._include_defender  = tk.BooleanVar(value=False)
        self._include_crash_dumps = tk.BooleanVar(value=False)
        self._collecting        = False
        self._logo_image        = None  # keep reference to avoid GC
        self._icon_image        = None  # taskbar/titlebar icon reference

        self._apply_icon()
        self._build_ui()
        self._center()

    def _apply_icon(self):
        """Set window + taskbar icon from embedded ICO/PNG."""
        import base64 as _b64, io as _io, tempfile as _tmp, os as _os
        try:
            from PIL import Image as _Image, ImageTk as _ImageTk
            # Use PNG for PhotoImage (works cross-platform, no temp file needed)
            raw_png = _b64.b64decode(_ICON_PNG_B64)
            img = _Image.open(_io.BytesIO(raw_png))
            self._icon_image = _ImageTk.PhotoImage(img)
            self.iconphoto(True, self._icon_image)

            # On Windows, also write ICO to temp and set wm_iconbitmap for taskbar
            if sys.platform == "win32":
                raw_ico = _b64.b64decode(_ICON_ICO_B64)
                ico_path = _os.path.join(_tmp.gettempdir(), "_innergy_tray.ico")
                with open(ico_path, "wb") as fh:
                    fh.write(raw_ico)
                self.iconbitmap(ico_path)
        except Exception:
            pass  # icon is cosmetic — never crash on failure

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_ui(self):
        # ── Header bar ──────────────────────────────────────────────────
        header = tk.Frame(self, bg=C_DARK)
        header.pack(fill="x")

        # Logo image
        try:
            import base64 as _b64, io as _io
            from PIL import Image as _Image, ImageTk as _ImageTk
            raw = _b64.b64decode(_LOGO_B64)
            img = _Image.open(_io.BytesIO(raw))
            self._logo_image = _ImageTk.PhotoImage(img)
            tk.Label(
                header,
                image=self._logo_image,
                bg=C_DARK,
                padx=16, pady=12,
            ).pack(side="left")
        except Exception:
            # Fallback text logo if Pillow not available in bundled exe
            tk.Label(
                header,
                text="INNERGY®",
                bg=C_DARK, fg=C_WHITE,
                font=(FONT, 20, "bold"),
                padx=16, pady=12,
            ).pack(side="left")

        # Sub-title
        tk.Label(
            header,
            text="Log Collector",
            bg=C_DARK, fg="#8888AA",
            font=(FONT, 12),
            pady=12,
        ).pack(side="left")

        # ? Help button — top right
        tk.Button(
            header,
            text=" ? ",
            bg="#444460", fg=C_WHITE,
            font=(FONT, 10, "bold"),
            activebackground="#555575",
            activeforeground=C_WHITE,
            relief="flat",
            cursor="hand2",
            bd=0,
            padx=8, pady=6,
            command=self._show_help,
        ).pack(side="right", padx=12, pady=10)

        # Orange accent line
        tk.Frame(self, bg=C_ORANGE, height=3).pack(fill="x")

        # ── Body ────────────────────────────────────────────────────────
        body = tk.Frame(self, bg=C_DARK, padx=16, pady=12)
        body.pack(fill="both", expand=True)

        # Admin status banner
        if self._admin:
            admin_frame = tk.Frame(body, bg="#163A24", padx=10, pady=8)
            admin_frame.pack(fill="x", pady=(0, 10))
            tk.Label(
                admin_frame,
                text="✔  Running as Administrator — full log collection enabled.",
                bg="#163A24", fg="#4ADE80",
                font=(FONT, 10, "bold"),
                justify="left",
            ).pack(anchor="w")
        else:
            admin_frame = tk.Frame(body, bg="#3A1616", padx=10, pady=8)
            admin_frame.pack(fill="x", pady=(0, 4))
            tk.Label(
                admin_frame,
                text="✘  Administrator access required",
                bg="#3A1616", fg="#F87171",
                font=(FONT, 11, "bold"),
                justify="left",
            ).pack(anchor="w")
            tk.Label(
                admin_frame,
                text="This tool must be run as Administrator to collect logs.\n"
                     "Without elevation, most event logs and system files will be inaccessible.",
                bg="#3A1616", fg="#FCA5A5",
                font=(FONT, 9),
                justify="left",
            ).pack(anchor="w", pady=(3, 6))
            tk.Button(
                admin_frame,
                text="  ⬆  Re-launch as Administrator  ",
                bg=C_ORANGE, fg=C_WHITE,
                font=(FONT, 10, "bold"),
                activebackground="#d04510",
                activeforeground=C_WHITE,
                relief="flat",
                cursor="hand2",
                command=relaunch_as_admin,
            ).pack(anchor="w", ipady=5)

        # Separator
        tk.Frame(body, bg="#444460", height=1).pack(fill="x", pady=(0, 10))

        # MV path
        tk.Label(body, text="Microvellum install path:", bg=C_DARK, fg="#AAAACC",
                 font=(FONT, 9)).pack(anchor="w")
        mv_row = tk.Frame(body, bg=C_DARK)
        mv_row.pack(fill="x", pady=(2, 10))
        self._mv_entry = tk.Entry(
            mv_row,
            textvariable=self._mv_path,
            bg="#2A2A40", fg=C_WHITE,
            insertbackground=C_WHITE,
            font=(FONT, 10),
            relief="flat",
            width=52,
        )
        self._mv_entry.pack(side="left", fill="x", expand=True, ipady=5)
        tk.Button(
            mv_row,
            text="Browse",
            bg=C_ORANGE, fg=C_WHITE,
            font=(FONT, 9, "bold"),
            activebackground="#d04510",
            activeforeground=C_WHITE,
            relief="flat",
            cursor="hand2",
            command=self._browse_mv,
        ).pack(side="left", padx=(6, 0), ipady=5, ipadx=8)

        # Separator
        tk.Frame(body, bg="#444460", height=1).pack(fill="x", pady=(0, 8))

        # ── Optional extras ──────────────────────────────────────────────
        tk.Label(body, text="Optional log sources:", bg=C_DARK, fg="#AAAACC",
                 font=(FONT, 9)).pack(anchor="w", pady=(0, 4))

        def_row = tk.Frame(body, bg=C_DARK)
        def_row.pack(fill="x", pady=(0, 3))
        tk.Checkbutton(
            def_row,
            text="Include Windows Defender event logs",
            variable=self._include_defender,
            bg=C_DARK, fg=C_WHITE,
            selectcolor="#444460",
            activebackground=C_DARK,
            activeforeground=C_WHITE,
            font=(FONT, 10),
        ).pack(side="left")
        tk.Label(def_row, text="⚠ may substantially increase file size",
                 bg=C_DARK, fg="#F39C12", font=(FONT, 8, "italic")).pack(side="left", padx=(8, 0))

        crash_row = tk.Frame(body, bg=C_DARK)
        crash_row.pack(fill="x", pady=(0, 6))
        tk.Checkbutton(
            crash_row,
            text="Include crash dump files",
            variable=self._include_crash_dumps,
            bg=C_DARK, fg=C_WHITE,
            selectcolor="#444460",
            activebackground=C_DARK,
            activeforeground=C_WHITE,
            font=(FONT, 10),
        ).pack(side="left")
        tk.Label(crash_row, text="⚠ may substantially increase file size",
                 bg=C_DARK, fg="#F39C12", font=(FONT, 8, "italic")).pack(side="left", padx=(8, 0))

        # Separator
        tk.Frame(body, bg="#444460", height=1).pack(fill="x", pady=(0, 10))

        # Collect button
        self._collect_btn = tk.Button(
            body,
            text="Collect Logs",
            bg=C_ORANGE if self._admin else "#555555",
            fg=C_WHITE,
            font=(FONT, 13, "bold"),
            activebackground="#d04510",
            activeforeground=C_WHITE,
            relief="flat",
            cursor="hand2" if self._admin else "arrow",
            state="normal" if self._admin else "disabled",
            command=self._start_collection,
        )
        self._collect_btn.pack(fill="x", ipady=9, pady=(0, 8))

        # Progress bar
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "INNERGY.Horizontal.TProgressbar",
            troughcolor="#2A2A40",
            background=C_ORANGE,
            thickness=6,
        )
        self._progress = ttk.Progressbar(
            body, orient="horizontal", mode="indeterminate",
            style="INNERGY.Horizontal.TProgressbar",
        )
        self._progress.pack(fill="x", pady=(0, 8))

        # Log output box
        tk.Label(body, text="Collection log:", bg=C_DARK, fg="#AAAACC",
                 font=(FONT, 9)).pack(anchor="w")
        log_frame = tk.Frame(body, bg="#1A1A2E", bd=0)
        log_frame.pack(fill="both", expand=True, pady=(2, 0))
        scrollbar = tk.Scrollbar(log_frame, bg=C_DARK, troughcolor="#1A1A2E",
                                 activebackground=C_ORANGE, width=10)
        scrollbar.pack(side="right", fill="y")
        self._log_text = tk.Text(
            log_frame,
            bg="#1A1A2E", fg="#B0B8CC",
            font=(FONT_MONO, 9),
            relief="flat",
            state="disabled",
            yscrollcommand=scrollbar.set,
            height=14,
            width=72,
            wrap="none",
            padx=8, pady=6,
            selectbackground=C_ORANGE,
            selectforeground=C_WHITE,
        )
        self._log_text.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=self._log_text.yview)

        # Success banner (hidden until done)
        self._banner = tk.Label(
            body, text="",
            bg="#1A6B3A", fg=C_WHITE,
            font=(FONT, 10, "bold"),
            pady=10, padx=12,
            wraplength=580,
            justify="left",
        )

    # ------------------------------------------------------------------
    # Help popup
    # ------------------------------------------------------------------

    def _show_help(self):
        win = tk.Toplevel(self)
        win.title("About — INNERGY Log Collector")
        win.configure(bg=C_DARK)
        win.resizable(True, True)
        win.minsize(560, 420)
        win.transient(self)
        win.grab_set()

        # Header
        hdr = tk.Frame(win, bg=C_DARK)
        hdr.pack(fill="x")
        tk.Label(hdr, text="INNERGY® Log Collector", bg=C_DARK, fg=C_WHITE,
                 font=(FONT, 14, "bold"), padx=16, pady=12).pack(side="left")
        tk.Frame(win, bg=C_ORANGE, height=3).pack(fill="x")

        # Scrollable Text widget — most reliable cross-platform scroll+wrap
        txt_frame = tk.Frame(win, bg=C_DARK)
        txt_frame.pack(fill="both", expand=True, padx=0, pady=0)

        vsb = tk.Scrollbar(txt_frame, orient="vertical",
                           bg="#2A2A40", troughcolor="#2A2A40",
                           activebackground=C_ORANGE, width=10)
        vsb.pack(side="right", fill="y")

        txt = tk.Text(
            txt_frame,
            bg=C_DARK, fg="#CCCCDD",
            font=(FONT, 10),
            relief="flat",
            wrap="word",
            padx=18, pady=12,
            spacing1=2, spacing3=2,
            yscrollcommand=vsb.set,
            cursor="arrow",
            width=62, height=26,
        )
        txt.pack(side="left", fill="both", expand=True)
        vsb.config(command=txt.yview)

        # Tag definitions
        txt.tag_configure("h1",      font=(FONT, 12, "bold"), foreground=C_ORANGE,
                          spacing1=10, spacing3=4)
        txt.tag_configure("divider", font=(FONT, 1),          foreground=C_ORANGE,
                          background=C_ORANGE, spacing1=0, spacing3=8)
        txt.tag_configure("body",    font=(FONT, 10),         foreground="#CCCCDD",
                          spacing3=10)
        txt.tag_configure("grp",     font=(FONT, 10, "bold"), foreground=C_WHITE,
                          background="#2A2A40", spacing1=6, spacing3=6,
                          lmargin1=0, lmargin2=0)
        txt.tag_configure("bullet",  font=(FONT, 10),         foreground="#CCCCDD",
                          lmargin1=20, lmargin2=36, spacing1=2, spacing3=2)
        txt.tag_configure("sep",     font=(FONT, 1),          foreground="#444460",
                          background="#444460", spacing1=4, spacing3=8)

        def ins(content, *tags):
            txt.insert("end", content, tags)

        # ── Overview ──────────────────────────────────────────────────
        ins("Overview\n", "h1")
        ins("─" * 80 + "\n", "divider")
        ins(HELP_OVERVIEW + "\n", "body")

        # ── What is collected ─────────────────────────────────────────
        ins("What is collected\n", "h1")
        ins("─" * 80 + "\n", "divider")

        for group_name, items in HELP_SOURCES:
            ins(f"  {group_name}\n", "grp")
            for item in items:
                ins(f"  •  {item}\n", "bullet")
            ins("─" * 80 + "\n", "sep")

        txt.config(state="disabled")

        # Mousewheel scrolling
        def _mw(e):
            txt.yview_scroll(int(-1 * (e.delta / 120)), "units")
        win.bind("<MouseWheel>", _mw)

        # Close button
        tk.Frame(win, bg="#2A2A40", height=1).pack(fill="x")
        tk.Button(
            win, text="Close",
            bg=C_ORANGE, fg=C_WHITE,
            font=(FONT, 10, "bold"),
            activebackground="#d04510", activeforeground=C_WHITE,
            relief="flat", cursor="hand2",
            command=win.destroy,
        ).pack(pady=12, ipadx=24, ipady=6)

        # Center popup over parent
        win.update_idletasks()
        pw = win.winfo_reqwidth()
        ph = win.winfo_reqheight()
        px = self.winfo_x() + (self.winfo_width()  - pw) // 2
        py = self.winfo_y() + (self.winfo_height() - ph) // 2
        win.geometry(f"{pw}x{ph}+{max(0,px)}+{max(0,py)}")

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _browse_mv(self):
        path = filedialog.askdirectory(title="Select Microvellum install directory")
        if path:
            self._mv_path.set(path)

    def _start_collection(self):
        if self._collecting:
            return
        self._collecting = True
        self._collect_btn.config(state="disabled", bg="#555555")
        self._banner.pack_forget()
        self._progress.start(12)
        self._append_log("Starting collection …\n")

        collector = LogCollector(
            mv_path=self._mv_path.get(),
            include_defender=self._include_defender.get(),
            include_crash_dumps=self._include_crash_dumps.get(),
            log_fn=self._append_log,
            done_fn=self._on_done,
        )
        t = threading.Thread(target=collector.run, daemon=True)
        t.start()

    def _on_done(self, zip_path, error):
        self.after(0, lambda: self._finish(zip_path, error))

    def _finish(self, zip_path, error):
        self._progress.stop()
        self._collecting = False
        if error:
            self._append_log(f"\n[FAILED] {error}\n")
            self._collect_btn.config(
                state="normal" if self._admin else "disabled",
                bg=C_ORANGE if self._admin else "#555555",
            )
        else:
            self._append_log(f"\nDone! ZIP saved to:\n  {zip_path}\n")
            self._banner.config(
                text=f"✔  Collection complete\n{zip_path}",
                bg="#1A6B3A",
            )
            self._banner.pack(fill="x", pady=(8, 0))

    def _append_log(self, msg: str):
        def _do():
            self._log_text.config(state="normal")
            self._log_text.insert("end", msg + "\n" if not msg.endswith("\n") else msg)
            self._log_text.see("end")
            self._log_text.config(state="disabled")
        self.after(0, _do)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _center(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"+{(sw-w)//2}+{(sh-h)//2}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app = App()
    app.mainloop()
