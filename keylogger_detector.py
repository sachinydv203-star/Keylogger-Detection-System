"""
keylogger_detector.py
---------------------
Heuristic scanner for processes that MAY be keyloggers.

Important: everything here is an INDICATOR, not proof. A finding means
"suspicious, please investigate", never "confirmed malware".

Heuristics (each adds to a 0-100 score):
  1. Process / script name contains a known keylogger-related keyword.
  2. Executable (or Python script) runs from Temp, Downloads, Public,
     Recycle Bin or a Startup folder.
  3. A Windows system process name (svchost.exe ...) running from the wrong
     folder (masquerading).
  4. Python scripts whose source uses global keyboard-hook APIs (pynput,
     keyboard, pyHook, SetWindowsHookEx, GetAsyncKeyState), plus extra weight
     if the same script has e-mail/network code (possible exfiltration).
  5. Linux only: non-standard process holding a raw /dev/input/event* device.

Score -> level:  >=70 HIGH,  >=40 MEDIUM,  >=25 LOW,  otherwise not reported.
"""
from __future__ import annotations

import os
import queue
import re
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

import psutil

DISCLAIMER = ("Findings are heuristic SUSPICIOUS INDICATORS, not confirmed malware. "
              "Many legitimate tools (hotkey utilities, remote-support software, "
              "installers) trigger the same signals. Verify before taking action.")

LEVEL_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
MIN_REPORT_SCORE = 25
MAX_SCRIPT_BYTES = 512 * 1024
SCRIPT_EXTENSIONS = (".py", ".pyw", ".ps1", ".vbs", ".bat", ".js")

SUSPICIOUS_NAME_KEYWORDS = (
    "keylog", "logkeys", "kidlogger", "refog", "ardamax", "spyrix", "actualspy",
    "hookdump", "klogger", "ikeymonitor", "keysniff", "keyhook", "kbdhook",
    "keycapture", "keyspy", "ghostlogger", "allspy", "spyagent",
)

# (lower-case fragment using backslashes, weight, description)
PATH_RULES = (
    ("\\temp\\", 25, "runs from a Temp folder"),
    ("\\tmp\\", 25, "runs from a tmp folder"),
    ("\\dev\\shm\\", 25, "runs from shared memory (/dev/shm)"),
    ("\\users\\public\\", 25, "runs from the Public user folder"),
    ("$recycle.bin", 30, "runs from the Recycle Bin"),
    ("\\start menu\\programs\\startup\\", 20, "runs from a Startup (persistence) folder"),
    ("\\downloads\\", 15, "runs from a Downloads folder"),
)

EXPECTED_LOCATIONS = {
    "svchost.exe": ("\\windows\\system32\\",),
    "csrss.exe": ("\\windows\\system32\\",),
    "lsass.exe": ("\\windows\\system32\\",),
    "winlogon.exe": ("\\windows\\system32\\",),
    "services.exe": ("\\windows\\system32\\",),
    "smss.exe": ("\\windows\\system32\\",),
    "wininit.exe": ("\\windows\\system32\\",),
    "spoolsv.exe": ("\\windows\\system32\\",),
    "taskhostw.exe": ("\\windows\\system32\\",),
    "dwm.exe": ("\\windows\\system32\\",),
    "explorer.exe": ("\\windows\\explorer.exe",),
}

SCRIPT_PATTERNS = (
    (re.compile(r"\b(?:from|import)\s+pynput\b", re.I), 35,
     "references 'pynput' (global keyboard/mouse hook library)"),
    (re.compile(r"\bimport\s+keyboard\b|\bfrom\s+keyboard\s+import\b", re.I), 35,
     "references 'keyboard' (global key hook library)"),
    (re.compile(r"\bpyhook\b", re.I), 35, "references 'pyHook' (Windows key hook library)"),
    (re.compile(r"\bpyxhook\b", re.I), 35, "references 'pyxhook' (X11 key hook library)"),
    (re.compile(r"SetWindowsHookEx", re.I), 40, "calls SetWindowsHookEx (system-wide hook API)"),
    (re.compile(r"GetAsyncKeyState", re.I), 35, "calls GetAsyncKeyState (key polling API)"),
)
NETWORK_PATTERN = re.compile(
    r"\b(?:smtplib|ftplib|urlopen|socket\.socket|requests\.(?:post|put))\b|webhook", re.I)

# Linux processes that legitimately read /dev/input devices.
INPUT_DEVICE_ALLOWLIST = {
    "xorg", "xwayland", "x", "gnome-shell", "mutter", "kwin_x11", "kwin_wayland",
    "systemd-logind", "upowerd", "libinput", "weston", "sway", "xfwm4",
    "gsd-media-keys", "gsd-power", "acpid", "ibus-daemon", "thermald",
}


# ---------------------------------------------------------------- data classes
def score_to_level(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


@dataclass
class Finding:
    pid: int
    name: str
    exe: str
    cmdline: str
    score: int
    level: str
    reasons: List[str]
    detected_at: str

    @property
    def key(self) -> Tuple[int, str]:
        return (self.pid, self.name)


@dataclass
class ScanResult:
    findings: List[Finding]
    processes_scanned: int
    skipped: int
    duration: float
    finished_at: str


def overall_status(findings: List[Finding]) -> Tuple[str, str]:
    """Return (STATUS, explanation) for the dashboard."""
    if any(f.level == "HIGH" for f in findings):
        return "ALERT", "High-scoring SUSPICIOUS indicators found - investigate now"
    if any(f.level == "MEDIUM" for f in findings):
        return "WARNING", "Medium-scoring suspicious indicators found"
    if findings:
        return "NOTICE", "Low-scoring indicators only (often benign)"
    return "CLEAN", "No suspicious keylogger indicators detected"


# --------------------------------------------------------------------- helpers
def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _path_reason(path: str) -> Optional[Tuple[int, str]]:
    if not path:
        return None
    norm = path.lower().replace("/", "\\")
    for fragment, weight, text in PATH_RULES:
        if fragment in norm:
            return weight, text
    return None


def _is_interpreter(lower_name: str) -> bool:
    return lower_name.startswith("python") or lower_name in ("py.exe", "py")


# -------------------------------------------------------------------- detector
class KeyloggerDetector:
    def __init__(self) -> None:
        self._own_pid = os.getpid()

    def scan(self) -> ScanResult:
        started = time.time()
        findings: List[Finding] = []
        scanned = skipped = 0
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                if proc.info["pid"] in (0, 4, self._own_pid):
                    continue
                scanned += 1
                finding = self.analyze_process(proc)
                if finding:
                    findings.append(finding)
            except psutil.NoSuchProcess:
                continue                       # process ended mid-scan
            except Exception:                  # AccessDenied, OSError, anything odd
                skipped += 1
        findings.sort(key=lambda f: (-LEVEL_RANK[f.level], -f.score, f.name.lower()))
        return ScanResult(findings, scanned, skipped, time.time() - started,
                          datetime.now().strftime("%H:%M:%S"))

    def analyze_process(self, proc: psutil.Process) -> Optional[Finding]:
        info = proc.info
        name = info.get("name") or ""
        exe = info.get("exe") or ""
        args = info.get("cmdline") or []
        lname = name.lower()
        reasons: List[str] = []
        score = 0

        # 1. Suspicious names (process, executable, or script argument)
        script_args = [a for a in args[1:] if a.lower().endswith(SCRIPT_EXTENSIONS)]
        haystack = " ".join([lname, _basename(exe).lower()] +
                            [_basename(a).lower() for a in script_args])
        matched = next((k for k in SUSPICIOUS_NAME_KEYWORDS if k in haystack), None)
        if matched:
            score += 50
            reasons.append(f"Name/script contains keylogger-related keyword '{matched}'")

        # 2. Suspicious executable location
        hit = _path_reason(exe)
        if hit:
            score += hit[0]
            reasons.append(f"Executable {hit[1]}")

        # 3. System-process name in the wrong place (Windows)
        if sys.platform == "win32" and exe and lname in EXPECTED_LOCATIONS:
            norm = exe.lower().replace("/", "\\")
            if not any(good in norm for good in EXPECTED_LOCATIONS[lname]):
                score += 60
                reasons.append(f"System process name '{name}' running from unexpected "
                               f"location (possible masquerading)")

        # 4. Python scripts using keyboard-hook APIs
        if _is_interpreter(lname):
            script = self._locate_script(proc, args)
            if script is not None:
                hit = _path_reason(str(script))
                if hit:
                    score += hit[0]
                    reasons.append(f"Script {hit[1]}")
                for weight, desc in self._scan_script(script):
                    score += weight
                    reasons.append(f"Script {desc}")

        # 5. Linux: raw input device access by a non-standard process
        if sys.platform.startswith("linux") and lname not in INPUT_DEVICE_ALLOWLIST:
            try:
                for opened in proc.open_files():
                    if opened.path.startswith("/dev/input/event"):
                        score += 40
                        reasons.append(f"Has raw input device open ({opened.path}) - "
                                       f"unusual for ordinary applications")
                        break
            except (psutil.Error, OSError):
                pass

        if score < MIN_REPORT_SCORE:
            return None
        score = min(score, 100)
        return Finding(pid=proc.info["pid"], name=name or "(unknown)",
                       exe=exe, cmdline=" ".join(args), score=score,
                       level=score_to_level(score), reasons=reasons,
                       detected_at=datetime.now().strftime("%H:%M:%S"))

    @staticmethod
    def _locate_script(proc: psutil.Process, args: List[str]) -> Optional[Path]:
        for arg in args[1:]:
            if arg.lower().endswith((".py", ".pyw")):
                try:
                    candidate = Path(arg)
                    if not candidate.is_absolute():
                        candidate = Path(proc.cwd()) / candidate
                    return candidate
                except (psutil.Error, OSError, ValueError):
                    return None
        return None

    @staticmethod
    def _scan_script(path: Path) -> List[Tuple[int, str]]:
        """Read-only static check of a script's source text."""
        hits: List[Tuple[int, str]] = []
        try:
            if not path.is_file() or path.stat().st_size > 2 * MAX_SCRIPT_BYTES:
                return hits
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                text = handle.read(MAX_SCRIPT_BYTES)
        except (OSError, ValueError):
            return hits
        for pattern, weight, description in SCRIPT_PATTERNS:
            if pattern.search(text):
                hits.append((weight, description))
        if hits and NETWORK_PATTERN.search(text):
            hits.append((20, "also contains e-mail/network code (possible data exfiltration)"))
        return hits


# ---------------------------------------------------------------------- thread
class DetectorThread(threading.Thread):
    """Runs scans in the background and posts results to the GUI's queue."""

    def __init__(self, detector: KeyloggerDetector, out_queue: "queue.Queue",
                 interval: float = 15.0) -> None:
        super().__init__(name="DetectorThread", daemon=True)
        self.detector = detector
        self.out_queue = out_queue
        self.interval = interval
        self._stop_flag = threading.Event()
        self._wake = threading.Event()

    def request_scan(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop_flag.set()
        self._wake.set()

    def run(self) -> None:
        while not self._stop_flag.is_set():
            try:
                self.out_queue.put(("scan", self.detector.scan()))
            except Exception as exc:
                self.out_queue.put(("error", f"Detection scan failed: {exc}"))
            self._wake.wait(self.interval)
            self._wake.clear()