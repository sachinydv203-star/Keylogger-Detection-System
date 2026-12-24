"""
keyboard_monitor.py
-------------------
Records key presses that happen INSIDE the visible test-area widget only.

Scope is enforced by design: we use Tkinter's widget-level <KeyPress> binding,
which Tk only delivers to this widget while it has focus. Keystrokes typed in
any other window never reach this code.
"""
from __future__ import annotations

import queue
import tkinter as tk

from file_manager import FileManager, FileManagerError, timestamp


def describe_key(event: tk.Event) -> str:
    """Human-readable key name: 'a' for printable keys, '[Return]' otherwise."""
    char = event.char
    if char and char.isprintable() and not char.isspace():
        return char
    return f"[{event.keysym}]"


class KeyboardMonitor:
    def __init__(self, widget: tk.Widget, event_queue: "queue.Queue",
                 file_manager: FileManager) -> None:
        self._widget = widget
        self._queue = event_queue
        self._fm = file_manager
        self._active = False
        self.count = 0
        # Bound once; the _active flag decides whether anything is recorded.
        self._widget.bind("<KeyPress>", self._on_key_press, add="+")

    @property
    def active(self) -> bool:
        return self._active

    def start(self) -> None:
        self._fm.write_marker(self._fm.keystrokes_path, "TEST SESSION STARTED")
        self._active = True

    def stop(self) -> None:
        self._active = False
        try:
            self._fm.write_marker(self._fm.keystrokes_path, "TEST SESSION STOPPED")
        except FileManagerError as exc:
            self._queue.put(("error", str(exc)))

    def reset_count(self) -> None:
        self.count = 0

    def _on_key_press(self, event: tk.Event) -> None:
        if not self._active:
            return
        ts = timestamp()
        key_text = describe_key(event)
        self.count += 1
        try:
            self._fm.log_keystroke(ts, key_text)          # saved immediately
        except FileManagerError as exc:
            self._queue.put(("error", str(exc)))
        self._queue.put(("key", {"time": ts, "key": key_text}))
        # No "break": the character still appears in the test area as normal.