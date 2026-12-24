"""
mouse_monitor.py
----------------
Records left / middle / right clicks that happen INSIDE the test-area widget.
Uses widget-level bindings, so clicks elsewhere are never seen.
"""
from __future__ import annotations

import queue
import sys
import tkinter as tk

from file_manager import FileManager, FileManagerError, timestamp

# Tk numbers the buttons differently on macOS (2 = right, 3 = middle).
if sys.platform == "darwin":
    BUTTON_NAMES = {1: "LEFT", 2: "RIGHT", 3: "MIDDLE"}
else:
    BUTTON_NAMES = {1: "LEFT", 2: "MIDDLE", 3: "RIGHT"}


class MouseMonitor:
    def __init__(self, widget: tk.Widget, event_queue: "queue.Queue",
                 file_manager: FileManager) -> None:
        self._widget = widget
        self._queue = event_queue
        self._fm = file_manager
        self._active = False
        self.count = 0
        for number in (1, 2, 3):
            self._widget.bind(f"<ButtonPress-{number}>", self._on_click, add="+")

    @property
    def active(self) -> bool:
        return self._active

    def start(self) -> None:
        self._fm.write_marker(self._fm.mouse_path, "TEST SESSION STARTED")
        self._active = True

    def stop(self) -> None:
        self._active = False
        try:
            self._fm.write_marker(self._fm.mouse_path, "TEST SESSION STOPPED")
        except FileManagerError as exc:
            self._queue.put(("error", str(exc)))

    def reset_count(self) -> None:
        self.count = 0

    def _on_click(self, event: tk.Event) -> None:
        if not self._active:
            return
        ts = timestamp()
        button = BUTTON_NAMES.get(event.num, f"BTN{event.num}")
        self.count += 1
        try:
            self._fm.log_mouse(ts, button, event.x, event.y)
        except FileManagerError as exc:
            self._queue.put(("error", str(exc)))
        self._queue.put(("mouse", {"time": ts, "button": button,
                                   "x": event.x, "y": event.y}))