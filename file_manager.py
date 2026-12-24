"""
file_manager.py
---------------
All file input/output for the project lives here.

* Creates keystrokes.txt, mouse_events.txt, detection_logs.txt and
  security_report.txt next to the source files.
* Every write opens the file, appends, and closes it again, so each event is
  on disk immediately (no manual "save" needed).
* A lock makes the writes safe if several threads log at the same time.
"""
from __future__ import annotations

import threading
from datetime import datetime
from pathlib import Path
from typing import List, Optional


class FileManagerError(Exception):
    """Raised when a log file cannot be created, written or cleared."""


def timestamp() -> str:
    """Return a millisecond-precision timestamp, e.g. 2026-11-19 14:03:22.123"""
    now = datetime.now()
    return f"{now:%Y-%m-%d %H:%M:%S}.{now.microsecond // 1000:03d}"


class FileManager:
    """Creates and writes the project's text files."""

    def __init__(self, base_dir: Optional[Path] = None) -> None:
        self.base_dir = (Path(base_dir).resolve() if base_dir
                         else Path(__file__).resolve().parent)
        self.keystrokes_path = self.base_dir / "keystrokes.txt"
        self.mouse_path = self.base_dir / "mouse_events.txt"
        self.detection_path = self.base_dir / "detection_logs.txt"
        self.report_path = self.base_dir / "security_report.txt"
        self._lock = threading.Lock()
        self.ensure_files()

    # ------------------------------------------------------------------ setup
    def all_paths(self) -> List[Path]:
        return [self.keystrokes_path, self.mouse_path,
                self.detection_path, self.report_path]

    def ensure_files(self) -> None:
        """Create the base folder and all four files if they do not exist."""
        try:
            self.base_dir.mkdir(parents=True, exist_ok=True)
            for path in self.all_paths():
                path.touch(exist_ok=True)
        except OSError as exc:
            raise FileManagerError(
                f"Cannot create log files in {self.base_dir}: {exc}") from exc

    # ---------------------------------------------------------------- writing
    def _append(self, path: Path, line: str) -> None:
        try:
            with self._lock:
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write(line.replace("\n", " ") + "\n")
        except OSError as exc:
            raise FileManagerError(f"Cannot write to {path.name}: {exc}") from exc

    def log_keystroke(self, ts: str, key_text: str) -> None:
        self._append(self.keystrokes_path, f"{ts} | KEY_PRESS | {key_text}")

    def log_mouse(self, ts: str, button: str, x: int, y: int) -> None:
        self._append(self.mouse_path,
                     f"{ts} | MOUSE_CLICK | {button:<6} | x={x} y={y}")

    def log_detection(self, level: str, message: str) -> None:
        self._append(self.detection_path, f"{timestamp()} | {level:<7} | {message}")

    def write_marker(self, path: Path, label: str) -> None:
        """Write a visible session boundary line such as TEST SESSION STARTED."""
        self._append(path, f"{timestamp()} | ---- {label} ----")

    # -------------------------------------------------------------- housekeeping
    def clear_logs(self) -> None:
        """Empty the three event/detection logs (the report is kept)."""
        try:
            with self._lock:
                for path in (self.keystrokes_path, self.mouse_path,
                             self.detection_path):
                    open(path, "w", encoding="utf-8").close()
        except OSError as exc:
            raise FileManagerError(f"Cannot clear logs: {exc}") from exc

    def write_report(self, text: str) -> Path:
        """Overwrite security_report.txt with the given report text."""
        try:
            with self._lock:
                with open(self.report_path, "w", encoding="utf-8") as handle:
                    handle.write(text)
        except OSError as exc:
            raise FileManagerError(f"Cannot write report: {exc}") from exc
        return self.report_path