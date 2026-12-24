"""
main.py - entry point.   Run with:  python main.py
"""
import sys
import tkinter as tk
from tkinter import messagebox


def main() -> int:
    if sys.version_info < (3, 8):
        print("Python 3.8 or newer is required.")
        return 1

    try:
        import psutil  # noqa: F401  (checked early for a friendly message)
    except ImportError:
        print("Missing dependency 'psutil'. Install it with:  pip install -r requirements.txt")
        return 1

    from file_manager import FileManager, FileManagerError
    from gui import DashboardApp

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Cannot open a window (no display available?): {exc}")
        return 1

    try:
        app = DashboardApp(root, FileManager())
    except FileManagerError as exc:
        messagebox.showerror("Startup error", str(exc))
        root.destroy()
        return 1
    except Exception as exc:                      # last-resort safety net
        messagebox.showerror("Unexpected error", f"{type(exc).__name__}: {exc}")
        root.destroy()
        return 1

    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())