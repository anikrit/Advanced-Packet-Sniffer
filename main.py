"""
main.py
-------
Entry point for the Advanced Packet Sniffer & Network Traffic Analyzer.

Works whether files are arranged in a flat layout (all .py files in the
same folder as main.py) or inside a src/ subfolder.

Usage:
    python main.py

Note:
    Real packet capture requires root/admin privileges.
    Without them, the app switches to simulation mode automatically.
"""

import tkinter as tk
import logging
import sys
import os

# -----------------------------------------------------------------------
# Path setup — supports BOTH layouts:
#
#   Flat layout (your current setup):
#       files/main.py
#       files/gui.py
#       files/sniffer.py
#       files/analyzer.py  ...etc
#
#   Subfolder layout:
#       files/main.py
#       files/src/gui.py
#       files/src/sniffer.py  ...etc
# -----------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

_SRC = os.path.join(_HERE, "src")
if os.path.isdir(_SRC):
    # src/ subfolder exists — use package imports
    from src.gui import PacketAnalyzerGUI
else:
    # Flat layout — modules are siblings of main.py
    from gui import PacketAnalyzerGUI

# Configure application-level logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)


def main() -> None:
    """Initialise and run the Tkinter application."""
    root = tk.Tk()
    root.resizable(True, True)

    app = PacketAnalyzerGUI(root)  # noqa: F841

    def on_close():
        if app._sniffer and app._sniffer.is_running():
            app._sniffer.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()


if __name__ == "__main__":
    main()
