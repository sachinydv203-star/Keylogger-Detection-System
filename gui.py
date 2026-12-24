"""
gui.py
------
Dark, cybersecurity-themed Tkinter dashboard.

Threading model: only this module touches Tk widgets. Monitors and the
detector thread post messages to ``ui_queue``; ``_poll_queue`` drains it every
100 ms on the Tk main thread, so the window never freezes.
"""
from __future__ import annotations

import platform
import queue
import tkinter as tk
from datetime import datetime
from tkinter import font as tkfont
from tkinter import messagebox, ttk
from typing import Dict, List, Optional, Tuple

from file_manager import FileManager, FileManagerError, timestamp
from keyboard_monitor import KeyboardMonitor
from keylogger_detector import (DISCLAIMER, DetectorThread, Finding,
                                KeyloggerDetector, ScanResult, overall_status)
from mouse_monitor import MouseMonitor

# ------------------------------------------------------------------- palette
BG, PANEL, PANEL_ALT, BORDER = "#0b0f14", "#111823", "#0b121b", "#1f2a3a"
FG, MUTED = "#d7e3f4", "#7f8ea3"
GREEN, CYAN, AMBER, RED, BLUE = "#00e5a0", "#22d3ee", "#ffb020", "#ff4d4f", "#4f8cff"
STATUS_COLORS = {"CLEAN": GREEN, "NOTICE": CYAN, "WARNING": AMBER,
                 "ALERT": RED, "SCANNING": MUTED}
DISABLED_BG = "#1b2430"


class DashboardApp:
    SCAN_INTERVAL_SECONDS = 15
    MAX_LOG_LINES = 500

    def __init__(self, root: tk.Tk, file_manager: FileManager) -> None:
        self.root = root
        self.fm = file_manager
        self.ui_queue: "queue.Queue" = queue.Queue()

        self.monitoring = False
        self._closing = False
        self.session_start: Optional[datetime] = None
        self.session_stop: Optional[datetime] = None
        self.kb_total = self.mouse_total = self.alert_total = 0
        self.scans_completed = 0
        self.latest_result: Optional[ScanResult] = None
        self.alert_history: List[str] = []
        self._seen: set = set()
        self._last_status: Optional[str] = None
        self._finding_by_iid: Dict[str, Finding] = {}
        self._button_colors: Dict[tk.Button, str] = {}

        self._configure_window()
        self._configure_fonts()
        self._configure_styles()
        self._build_header()
        self._build_controls()
        self._build_counters()
        self._build_body()
        self._build_statusbar()
        self._update_ui_state()

        # Monitors are attached to the visible test area ONLY.
        self.keyboard_monitor = KeyboardMonitor(self.test_area, self.ui_queue, self.fm)
        self.mouse_monitor = MouseMonitor(self.test_area, self.ui_queue, self.fm)

        # Detection runs independently from the moment the app opens.
        self.detector_thread = DetectorThread(KeyloggerDetector(), self.ui_queue,
                                              self.SCAN_INTERVAL_SECONDS)
        self.detector_thread.start()

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._poll_job = self.root.after(100, self._poll_queue)

    # ================================================================= setup
    def _configure_window(self) -> None:
        self.root.title("Keylogger Detection System")
        self.root.geometry("1240x820")
        self.root.minsize(1020, 700)
        self.root.configure(bg=BG)

    def _configure_fonts(self) -> None:
        families = set(tkfont.families(self.root))
        ui = next((f for f in ("Segoe UI", "SF Pro Text", "Helvetica Neue", "Ubuntu",
                               "DejaVu Sans", "Arial") if f in families), "TkDefaultFont")
        mono = next((f for f in ("Consolas", "Menlo", "DejaVu Sans Mono", "Courier New")
                     if f in families), "Courier")
        self.font_title = (ui, 18, "bold")
        self.font_big = (ui, 20, "bold")
        self.font_head = (ui, 11, "bold")
        self.font_bold = (ui, 10, "bold")
        self.font_ui = (ui, 10)
        self.font_small = (ui, 9)
        self.font_mono = (mono, 10)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL_ALT, fieldbackground=PANEL_ALT,
                        foreground=FG, rowheight=24, borderwidth=0, font=self.font_ui)
        style.configure("Treeview.Heading", background=BORDER, foreground=CYAN,
                        relief="flat", font=self.font_bold)
        style.map("Treeview", background=[("selected", "#1d3a52")],
                  foreground=[("selected", "#ffffff")])
        style.configure("Vertical.TScrollbar", background=BORDER, troughcolor=PANEL_ALT,
                        arrowcolor=FG, bordercolor=PANEL_ALT)

    # ============================================================== UI builders
    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=16, pady=(14, 6))
        logo = tk.Canvas(header, width=56, height=56, bg=BG, highlightthickness=0)
        logo.create_polygon(28, 4, 52, 12, 52, 30, 28, 52, 4, 30, 4, 12,
                            fill=PANEL, outline=GREEN, width=2)
        for row in range(2):                       # tiny keyboard inside the shield
            for col in range(3):
                x, y = 14 + col * 10, 20 + row * 9
                logo.create_rectangle(x, y, x + 7, y + 6, outline=GREEN)
        logo.pack(side="left")
        titles = tk.Frame(header, bg=BG)
        titles.pack(side="left", padx=12)
        tk.Label(titles, text="KEYLOGGER DETECTION SYSTEM", bg=BG, fg=GREEN,
                 font=self.font_title).pack(anchor="w")
        tk.Label(titles, text="Educational project  |  consent-based  |  "
                              "monitoring limited to the test window",
                 bg=BG, fg=MUTED, font=self.font_small).pack(anchor="w")

    def _make_button(self, parent, text, command, color) -> tk.Button:
        btn = tk.Button(parent, text=text, command=command, bg=color, fg="#0b0f14",
                        activebackground=color, activeforeground="#0b0f14",
                        disabledforeground="#4a5568", relief="flat", bd=0,
                        padx=16, pady=8, font=self.font_bold, cursor="hand2")
        self._button_colors[btn] = color
        return btn

    def _set_enabled(self, button: tk.Button, enabled: bool) -> None:
        button.config(state="normal" if enabled else "disabled",
                      bg=self._button_colors[button] if enabled else DISABLED_BG,
                      cursor="hand2" if enabled else "arrow")

    def _build_controls(self) -> None:
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=16, pady=6)
        self.btn_start = self._make_button(bar, "Start Monitoring", self.start_monitoring, GREEN)
        self.btn_stop = self._make_button(bar, "Stop Monitoring", self.stop_monitoring, RED)
        self.btn_scan = self._make_button(bar, "Scan Now", self.scan_now, CYAN)
        self.btn_clear = self._make_button(bar, "Clear Logs", self.clear_logs, AMBER)
        self.btn_export = self._make_button(bar, "Export Report", self.export_report, BLUE)
        for btn in (self.btn_start, self.btn_stop, self.btn_scan,
                    self.btn_clear, self.btn_export):
            btn.pack(side="left", padx=(0, 8))

    def _build_counters(self) -> None:
        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x", padx=16, pady=(4, 8))
        self.kb_var, self.mouse_var = tk.StringVar(value="0"), tk.StringVar(value="0")
        self.susp_var, self.alert_var = tk.StringVar(value="0"), tk.StringVar(value="0")
        for caption, var, color in (("KEYBOARD EVENTS", self.kb_var, GREEN),
                                    ("MOUSE EVENTS", self.mouse_var, CYAN),
                                    ("SUSPICIOUS PROCESSES", self.susp_var, AMBER),
                                    ("ALERTS RAISED", self.alert_var, RED)):
            card = tk.Frame(row, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
            tk.Label(card, textvariable=var, bg=PANEL, fg=color,
                     font=self.font_big).pack(padx=18, pady=(6, 0))
            tk.Label(card, text=caption, bg=PANEL, fg=MUTED,
                     font=self.font_small).pack(padx=18, pady=(0, 6))
            card.pack(side="left", fill="x", expand=True, padx=(0, 8))

    def _section(self, parent, title: str) -> Tuple[tk.Frame, tk.Frame]:
        outer = tk.Frame(parent, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        tk.Label(outer, text=title, bg=PANEL, fg=CYAN,
                 font=self.font_head).pack(anchor="w", padx=10, pady=(8, 4))
        body = tk.Frame(outer, bg=PANEL)
        body.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        return outer, body

    def _make_log(self, parent, height: int = 6) -> tk.Text:
        frame = tk.Frame(parent, bg=PANEL)
        frame.pack(fill="both", expand=True)
        text = tk.Text(frame, height=height, bg=PANEL_ALT, fg=FG, relief="flat",
                       wrap="word", state="disabled", font=self.font_mono,
                       highlightthickness=0, padx=8, pady=6)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        for tag, color in (("time", MUTED), ("key", GREEN), ("mouse", CYAN),
                           ("info", FG), ("warn", AMBER), ("danger", RED)):
            text.tag_configure(tag, foreground=color)
        return text

    def _build_body(self) -> None:
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        body.columnconfigure(0, weight=1, uniform="cols")
        body.columnconfigure(1, weight=1, uniform="cols")
        body.rowconfigure(0, weight=1)
        left = tk.Frame(body, bg=BG)
        right = tk.Frame(body, bg=BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(1, weight=1)
        left.rowconfigure(2, weight=1)
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=2)
        right.rowconfigure(2, weight=1)

        # ---- left column: test area + live keyboard + live mouse
        outer, sec = self._section(left, "Consent-Based Test Area")
        outer.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.session_banner = tk.Label(sec, text="", bg=PANEL, font=self.font_bold, anchor="w")
        self.session_banner.pack(fill="x", pady=(0, 4))
        tk.Label(sec, text="Type and click here. Only this box is monitored. "
                           "Never type real passwords.", bg=PANEL, fg=MUTED,
                 font=self.font_small, anchor="w").pack(fill="x", pady=(0, 4))
        self.test_area = tk.Text(sec, height=5, bg="#0a1018", fg=FG, wrap="word",
                                 insertbackground=GREEN, relief="flat", font=self.font_mono,
                                 highlightthickness=1, highlightbackground=BORDER,
                                 highlightcolor=GREEN, padx=8, pady=6, state="disabled")
        self.test_area.pack(fill="x")

        outer, sec = self._section(left, "Live Keyboard Events")
        outer.grid(row=1, column=0, sticky="nsew", pady=(0, 8))
        self.key_log = self._make_log(sec)
        outer, sec = self._section(left, "Live Mouse Events")
        outer.grid(row=2, column=0, sticky="nsew")
        self.mouse_log = self._make_log(sec)

        # ---- right column: status + processes + alerts
        outer, sec = self._section(right, "Keylogger Detection Status")
        outer.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.status_label = tk.Label(sec, text="SCANNING...", bg=PANEL, fg=MUTED,
                                     font=self.font_title, anchor="w")
        self.status_label.pack(fill="x")
        self.status_detail = tk.Label(sec, text="First scan in progress", bg=PANEL, fg=FG,
                                      font=self.font_ui, anchor="w")
        self.status_detail.pack(fill="x")
        self.scan_info = tk.Label(sec, text="", bg=PANEL, fg=MUTED, font=self.font_small, anchor="w")
        self.scan_info.pack(fill="x")
        tk.Label(sec, text=DISCLAIMER, bg=PANEL, fg=MUTED, font=self.font_small,
                 anchor="w", justify="left", wraplength=520).pack(fill="x", pady=(4, 0))

        outer, sec = self._section(right, "Suspicious Process Detection")
        outer.grid(row=1, column=0, sticky="nsew", pady=(0, 8))
        tree_frame = tk.Frame(sec, bg=PANEL)
        tree_frame.pack(fill="both", expand=True)
        columns = ("pid", "name", "level", "score", "path")
        self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=6)
        for col, title, width, stretch in (("pid", "PID", 60, False), ("name", "Process", 140, False),
                                           ("level", "Level", 80, False), ("score", "Score", 60, False),
                                           ("path", "Executable Path", 300, True)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, stretch=stretch, anchor="w")
        for level, color in (("HIGH", RED), ("MEDIUM", AMBER), ("LOW", CYAN)):
            self.tree.tag_configure(level, foreground=color)
        scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        details_wrap = tk.Frame(sec, bg=PANEL)
        details_wrap.pack(fill="x", pady=(8, 0))
        self.details = self._make_log(details_wrap, height=7)
        self._set_text(self.details, "Select a process above to see why it was flagged.")

        outer, sec = self._section(right, "Security Alerts")
        outer.grid(row=2, column=0, sticky="nsew")
        self.alert_log = self._make_log(sec)

    def _build_statusbar(self) -> None:
        self.statusbar = tk.Label(self.root, text=f"Log folder: {self.fm.base_dir}",
                                  bg=PANEL, fg=MUTED, font=self.font_small, anchor="w", padx=12)
        self.statusbar.pack(fill="x", side="bottom")

    # ============================================================ text helpers
    def _append(self, widget: tk.Text, segments: List[Tuple[str, str]]) -> None:
        widget.configure(state="normal")
        for text, tag in segments:
            widget.insert("end", text, tag)
        widget.insert("end", "\n")
        lines = int(widget.index("end-1c").split(".")[0])
        if lines > self.MAX_LOG_LINES:
            widget.delete("1.0", f"{lines - self.MAX_LOG_LINES + 1}.0")
        widget.see("end")
        widget.configure(state="disabled")

    @staticmethod
    def _set_text(widget: tk.Text, content: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", content)
        widget.configure(state="disabled")

    def _clear_text(self, widget: tk.Text) -> None:
        self._set_text(widget, "")

    def _set_statusbar(self, message: str) -> None:
        self.statusbar.config(text=message)

    def _log_detection(self, level: str, message: str) -> None:
        try:
            self.fm.log_detection(level, message)
        except FileManagerError as exc:
            self._set_statusbar(f"File error: {exc}")

    # ================================================================ commands
    def _update_ui_state(self) -> None:
        self._set_enabled(self.btn_start, not self.monitoring)
        self._set_enabled(self.btn_stop, self.monitoring)
        if self.monitoring:
            self.session_banner.config(
                text="● MONITORING ACTIVE - recording ONLY keys/clicks inside this box", fg=GREEN)
            self.test_area.config(state="normal")
            self.test_area.focus_set()
        else:
            self.session_banner.config(
                text="● MONITORING INACTIVE - nothing is being recorded", fg=MUTED)
            self.test_area.config(state="disabled")

    def start_monitoring(self) -> None:
        if self.monitoring:
            return
        agreed = messagebox.askokcancel(
            "Consent required",
            "This starts a visible test session.\n\n"
            "• Only keys pressed and mouse buttons clicked INSIDE the test box are recorded.\n"
            "• Nothing from other applications is captured.\n"
            "• Events are saved to keystrokes.txt and mouse_events.txt.\n\n"
            "Do NOT type real passwords or private data. Continue?", parent=self.root)
        if not agreed:
            return
        try:
            self.keyboard_monitor.start()
            self.mouse_monitor.start()
        except FileManagerError as exc:
            self.keyboard_monitor._active = self.mouse_monitor._active = False
            messagebox.showerror("File error", str(exc), parent=self.root)
            return
        self.monitoring = True
        self.session_start, self.session_stop = datetime.now(), None
        self._update_ui_state()
        self._log_detection("INFO", "Test session started")
        self._set_statusbar("Monitoring active (test window only)")

    def stop_monitoring(self) -> None:
        if not self.monitoring:
            return
        self.keyboard_monitor.stop()
        self.mouse_monitor.stop()
        self.monitoring = False
        self.session_stop = datetime.now()
        self._update_ui_state()
        self._log_detection("INFO", "Test session stopped")
        self._set_statusbar(f"Monitoring stopped | Log folder: {self.fm.base_dir}")

    def scan_now(self) -> None:
        self.status_label.config(text="SCANNING...", fg=STATUS_COLORS["SCANNING"])
        self.detector_thread.request_scan()

    def clear_logs(self) -> None:
        if not messagebox.askyesno("Clear logs",
                                   "Empty keystrokes.txt, mouse_events.txt and "
                                   "detection_logs.txt and reset the dashboard?",
                                   parent=self.root):
            return
        try:
            self.fm.clear_logs()
        except FileManagerError as exc:
            messagebox.showerror("File error", str(exc), parent=self.root)
            return
        for widget in (self.key_log, self.mouse_log, self.alert_log):
            self._clear_text(widget)
        self.kb_total = self.mouse_total = self.alert_total = 0
        self.keyboard_monitor.reset_count()
        self.mouse_monitor.reset_count()
        for var in (self.kb_var, self.mouse_var, self.alert_var):
            var.set("0")
        self.alert_history.clear()
        self._seen.clear()                    # next scan re-raises current alerts
        self._log_detection("INFO", "Logs cleared by user")
        self._set_statusbar("Logs cleared")

    def export_report(self) -> None:
        try:
            path = self.fm.write_report(self._build_report())
        except FileManagerError as exc:
            messagebox.showerror("File error", str(exc), parent=self.root)
            return
        self._log_detection("INFO", f"Report exported to {path.name}")
        messagebox.showinfo("Report exported", f"Security report saved to:\n{path}",
                            parent=self.root)

    def _build_report(self) -> str:
        res = self.latest_result
        status, detail = overall_status(res.findings if res else [])
        fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S") if d else "n/a"
        lines = [
            "=" * 70, "KEYLOGGER DETECTION SYSTEM - SECURITY REPORT", "=" * 70,
            f"Generated : {fmt(datetime.now())}",
            f"Host      : {platform.node()} ({platform.platform()})", "",
            "1. TEST SESSION SUMMARY", "-" * 70,
            f"Monitoring active now     : {'Yes' if self.monitoring else 'No'}",
            f"Last session started      : {fmt(self.session_start)}",
            f"Last session stopped      : {fmt(self.session_stop)}",
            f"Keyboard events (test box): {self.kb_total}",
            f"Mouse events (test box)   : {self.mouse_total}", "",
            "2. DETECTION SUMMARY", "-" * 70,
            f"Overall status            : {status} - {detail}",
            f"Scans completed           : {self.scans_completed}",
            f"Processes in last scan    : {res.processes_scanned if res else 0}",
            f"Processes not inspectable : {res.skipped if res else 0} (access denied)",
            f"Suspicious processes      : {len(res.findings) if res else 0}", "",
            "3. FINDINGS (suspicious indicators, NOT confirmed malware)", "-" * 70,
        ]
        if res and res.findings:
            for f in res.findings:
                lines += [f"[{f.level}] {f.name} (PID {f.pid}) score={f.score}",
                          f"    Path   : {f.exe or 'N/A (access denied)'}",
                          f"    Command: {f.cmdline or 'N/A'}"]
                lines += [f"    - {reason}" for reason in f.reasons]
                lines.append("")
        else:
            lines += ["No suspicious indicators in the last scan.", ""]
        lines += ["4. ALERT HISTORY (this run)", "-" * 70]
        lines += self.alert_history or ["No alerts raised."]
        lines += ["", "5. NOTES", "-" * 70, DISCLAIMER,
                  "Keyboard/mouse capture was limited to the visible test area, with consent."]
        return "\n".join(lines) + "\n"

    # ============================================================ queue pump
    def _poll_queue(self) -> None:
        try:
            for _ in range(200):               # bounded batch keeps the UI responsive
                kind, payload = self.ui_queue.get_nowait()
                self._dispatch(kind, payload)
        except queue.Empty:
            pass
        finally:
            if not self._closing:
                self._poll_job = self.root.after(100, self._poll_queue)

    def _dispatch(self, kind: str, payload) -> None:
        if kind == "key":
            self.kb_total += 1
            self.kb_var.set(str(self.kb_total))
            self._append(self.key_log, [(payload["time"] + "  ", "time"),
                                        (payload["key"], "key")])
        elif kind == "mouse":
            self.mouse_total += 1
            self.mouse_var.set(str(self.mouse_total))
            self._append(self.mouse_log, [
                (payload["time"] + "  ", "time"),
                (f"{payload['button']} click  x={payload['x']} y={payload['y']}", "mouse")])
        elif kind == "scan":
            self._handle_scan(payload)
        elif kind == "error":
            self._append(self.alert_log, [(timestamp() + "  ", "time"),
                                          (f"[ERROR] {payload}", "warn")])
            self._set_statusbar(str(payload))

    # ============================================================ detection UI
    def _handle_scan(self, result: ScanResult) -> None:
        self.latest_result = result
        self.scans_completed += 1
        status, detail = overall_status(result.findings)
        self._refresh_table(result.findings)
        self.susp_var.set(str(len(result.findings)))
        self.status_label.config(text=status, fg=STATUS_COLORS[status])
        self.status_detail.config(text=detail)
        self.scan_info.config(
            text=f"Last scan {result.finished_at} | {result.processes_scanned} processes | "
                 f"{result.skipped} not inspectable | {result.duration:.1f}s | "
                 f"scans: {self.scans_completed}")

        current = {f.key for f in result.findings}
        self._seen &= current                  # forget processes that have exited
        for finding in result.findings:
            if finding.key not in self._seen:
                self._seen.add(finding.key)
                self._raise_alert(finding)

        if status != self._last_status:
            self._last_status = status
            self._log_detection("INFO", f"Detection status: {status} - {detail}")

    def _raise_alert(self, f: Finding) -> None:
        label, tag = {"HIGH": ("ALERT", "danger"), "MEDIUM": ("WARNING", "warn")}.get(
            f.level, ("NOTICE", "info"))
        message = (f"{f.level} indicator: {f.name} (PID {f.pid}) score={f.score} - "
                   f"{'; '.join(f.reasons)} [NOT confirmed malware]")
        self._log_detection(label, message)
        ts = timestamp()
        self.alert_history.append(f"{ts} [{label}] {message}")
        self.alert_total += 1
        self.alert_var.set(str(self.alert_total))
        self._append(self.alert_log, [
            (ts + "  ", "time"), (f"[{label}] ", tag),
            (f"{f.name} (PID {f.pid}) - {f.level} indicator, score {f.score} "
             f"- not confirmed malware", tag)])
        if f.level == "HIGH":
            self.root.bell()

    def _refresh_table(self, findings: List[Finding]) -> None:
        selected = self.tree.selection()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._finding_by_iid = {}
        for f in findings:
            iid = str(f.pid)
            self._finding_by_iid[iid] = f
            self.tree.insert("", "end", iid=iid, tags=(f.level,),
                             values=(f.pid, f.name, f.level, f.score,
                                     f.exe or "N/A (access denied)"))
        restored = [i for i in selected if i in self._finding_by_iid]
        if restored:
            self.tree.selection_set(restored)
        elif not findings:
            self._set_text(self.details, "No suspicious processes in the latest scan.")

    def _on_tree_select(self, _event=None) -> None:
        selection = self.tree.selection()
        finding = self._finding_by_iid.get(selection[0]) if selection else None
        if not finding:
            return
        lines = [f"Process : {finding.name} (PID {finding.pid})",
                 f"Level   : {finding.level} (score {finding.score}) - SUSPICIOUS INDICATOR, "
                 f"NOT CONFIRMED MALWARE",
                 f"Path    : {finding.exe or 'N/A (access denied)'}",
                 f"Command : {finding.cmdline or 'N/A'}", "Indicators:"]
        lines += [f"  - {reason}" for reason in finding.reasons]
        self._set_text(self.details, "\n".join(lines))

    # ================================================================= close
    def on_close(self) -> None:
        self._closing = True
        if self.monitoring:
            self.stop_monitoring()
        self.detector_thread.stop()
        try:
            self.root.after_cancel(self._poll_job)
        except Exception:
            pass
        self.root.destroy()