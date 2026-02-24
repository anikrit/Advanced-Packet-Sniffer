"""
gui.py
------
Graphical User Interface for the Advanced Packet Sniffer and Network
Traffic Analyzer.

Built with Python Tkinter. The GUI runs on the main thread; packet
capture runs in a background daemon thread via PacketSniffer so the
interface remains fully responsive at all times.

Layout:
    - Top toolbar: interface selector, Start/Stop buttons, filter bar.
    - Middle: Treeview table showing captured packets live.
    - Bottom left: Live statistics panel.
    - Bottom right: Top talkers list.
    - Status bar at the very bottom.
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import logging
from typing import Optional

from packet_model import Packet
from data_structures import PacketQueue, PacketHistory
from sniffer import PacketSniffer
from analyzer import Analyzer
from utils import (
    get_available_interfaces,
    format_bytes,
    packet_to_display_row,
)

logger = logging.getLogger(__name__)

# Colour palette
BG_DARK = "#1e1e2e"
BG_MID = "#2a2a3e"
BG_PANEL = "#313145"
FG_WHITE = "#cdd6f4"
FG_ACCENT = "#89b4fa"
FG_GREEN = "#a6e3a1"
FG_RED = "#f38ba8"
FG_YELLOW = "#f9e2af"
FG_MAUVE = "#cba6f7"
FG_PEACH = "#fab387"

PROTO_COLOURS = {
    "TCP": FG_ACCENT,
    "UDP": FG_GREEN,
    "ICMP": FG_YELLOW,
    "OTHER": FG_MAUVE,
}


class PacketAnalyzerGUI:
    """
    Main application window.

    Attributes:
        root (tk.Tk): Tkinter root window.
        history (PacketHistory): Full packet log shared with the analyzer.
        queue (PacketQueue): Bounded capture buffer.
        analyzer (Analyzer): Statistical analysis engine.
        sniffer (PacketSniffer): Packet capture engine.
    """

    COLUMNS = ("Time", "Source IP", "Destination IP", "Protocol", "Length (B)")
    UPDATE_INTERVAL_MS = 500  # GUI refresh interval in milliseconds

    def __init__(self, root: tk.Tk):
        """
        Build the GUI and wire up components.

        Args:
            root: The Tkinter root window.
        """
        self.root = root
        self.root.title("Advanced Packet Sniffer & Network Traffic Analyzer")
        self.root.configure(bg=BG_DARK)
        self.root.geometry("1200x720")
        self.root.minsize(900, 600)

        # Shared data structures
        self.history = PacketHistory()
        self.queue = PacketQueue(capacity=5000)
        self.analyzer = Analyzer(self.history)

        # Sniffer (created fresh on each start)
        self._sniffer: Optional[PacketSniffer] = None
        self._sniffing = False

        # Filter state
        self._filter_proto = tk.StringVar(value="ALL")
        self._filter_ip = tk.StringVar(value="")
        self._filter_min_size = tk.StringVar(value="")
        self._filter_max_size = tk.StringVar(value="")
        self._filter_active = False   # True while a filter is applied

        self._pending_packets = []
        self._lock = threading.Lock()

        self._build_ui()
        self._schedule_update()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        """Construct all widgets and layout."""
        self._build_toolbar()
        self._build_filter_bar()
        self._build_main_pane()
        self._build_status_bar()

    def _build_toolbar(self) -> None:
        """Top toolbar with interface selector and control buttons."""
        bar = tk.Frame(self.root, bg=BG_MID, pady=6, padx=10)
        bar.pack(fill=tk.X, side=tk.TOP)

        tk.Label(bar, text="Interface:", bg=BG_MID, fg=FG_WHITE,
                 font=("Helvetica", 10, "bold")).pack(side=tk.LEFT, padx=(0, 4))

        self._iface_var = tk.StringVar()
        interfaces = get_available_interfaces()
        if interfaces:
            self._iface_var.set(interfaces[0])

        iface_menu = ttk.Combobox(
            bar, textvariable=self._iface_var,
            values=interfaces, width=14, state="readonly"
        )
        iface_menu.pack(side=tk.LEFT, padx=4)

        self._btn_start = tk.Button(
            bar, text="▶  Start", bg=FG_GREEN, fg=BG_DARK,
            font=("Helvetica", 10, "bold"), relief=tk.FLAT,
            padx=10, pady=4, cursor="hand2",
            command=self._start_sniffing
        )
        self._btn_start.pack(side=tk.LEFT, padx=6)

        self._btn_stop = tk.Button(
            bar, text="■  Stop", bg=FG_RED, fg=BG_DARK,
            font=("Helvetica", 10, "bold"), relief=tk.FLAT,
            padx=10, pady=4, cursor="hand2", state=tk.DISABLED,
            command=self._stop_sniffing
        )
        self._btn_stop.pack(side=tk.LEFT, padx=2)

        tk.Button(
            bar, text="🗑  Clear", bg=BG_PANEL, fg=FG_WHITE,
            font=("Helvetica", 10), relief=tk.FLAT,
            padx=10, pady=4, cursor="hand2",
            command=self._clear_data
        ).pack(side=tk.LEFT, padx=6)

        # Simulation badge (shown when real capture is unavailable)
        self._sim_label = tk.Label(
            bar, text="", bg=BG_MID, fg=FG_YELLOW,
            font=("Helvetica", 9, "italic")
        )
        self._sim_label.pack(side=tk.RIGHT, padx=10)

    def _build_filter_bar(self) -> None:
        """Filter controls below the toolbar."""
        bar = tk.Frame(self.root, bg=BG_PANEL, pady=5, padx=10)
        bar.pack(fill=tk.X, side=tk.TOP)

        tk.Label(bar, text="Filter:", bg=BG_PANEL, fg=FG_ACCENT,
                 font=("Helvetica", 10, "bold")).pack(side=tk.LEFT, padx=(0, 6))

        # Protocol
        tk.Label(bar, text="Protocol:", bg=BG_PANEL,
                 fg=FG_WHITE, font=("Helvetica", 9)).pack(side=tk.LEFT)
        proto_menu = ttk.Combobox(
            bar, textvariable=self._filter_proto,
            values=["ALL", "TCP", "UDP", "ICMP", "OTHER"],
            width=7, state="readonly"
        )
        proto_menu.pack(side=tk.LEFT, padx=4)
        proto_menu.bind("<<ComboboxSelected>>", lambda _e: self._apply_filter())

        # IP address + match-mode selector (Any IP / Src only / Dst only)
        tk.Label(bar, text="  IP:", bg=BG_PANEL,
                 fg=FG_WHITE, font=("Helvetica", 9)).pack(side=tk.LEFT)
        ip_entry = ttk.Entry(bar, textvariable=self._filter_ip, width=16)
        ip_entry.pack(side=tk.LEFT, padx=(4, 0))
        ip_entry.bind("<Return>", lambda _e: self._apply_filter())

        self._ip_mode = tk.StringVar(value="Any")
        ip_mode_menu = ttk.Combobox(
            bar, textvariable=self._ip_mode,
            values=["Any", "Src", "Dst"],
            width=5, state="readonly"
        )
        ip_mode_menu.pack(side=tk.LEFT, padx=(2, 6))
        ip_mode_menu.bind("<<ComboboxSelected>>", lambda _e: self._apply_filter())

        # Size range
        tk.Label(bar, text="Min Size:", bg=BG_PANEL,
                 fg=FG_WHITE, font=("Helvetica", 9)).pack(side=tk.LEFT)
        ttk.Entry(bar, textvariable=self._filter_min_size, width=6).pack(side=tk.LEFT, padx=2)

        tk.Label(bar, text="Max:", bg=BG_PANEL,
                 fg=FG_WHITE, font=("Helvetica", 9)).pack(side=tk.LEFT)
        ttk.Entry(bar, textvariable=self._filter_max_size, width=6).pack(side=tk.LEFT, padx=2)

        tk.Button(
            bar, text="Apply", bg=FG_ACCENT, fg=BG_DARK,
            font=("Helvetica", 9, "bold"), relief=tk.FLAT,
            padx=8, cursor="hand2",
            command=self._apply_filter
        ).pack(side=tk.LEFT, padx=6)

        tk.Button(
            bar, text="Reset", bg=BG_MID, fg=FG_WHITE,
            font=("Helvetica", 9), relief=tk.FLAT,
            padx=8, cursor="hand2",
            command=self._reset_filter
        ).pack(side=tk.LEFT)

    def _build_main_pane(self) -> None:
        """Build the central area with the packet table and stats panels."""
        pane = tk.PanedWindow(self.root, orient=tk.VERTICAL,
                               bg=BG_DARK, sashwidth=4, sashrelief=tk.FLAT)
        pane.pack(fill=tk.BOTH, expand=True, padx=6, pady=(4, 0))

        # ---- Packet table ----
        table_frame = tk.Frame(pane, bg=BG_DARK)
        pane.add(table_frame, minsize=300)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Custom.Treeview",
                         background=BG_MID, foreground=FG_WHITE,
                         fieldbackground=BG_MID, rowheight=22,
                         font=("Courier New", 9))
        style.configure("Custom.Treeview.Heading",
                         background=BG_PANEL, foreground=FG_ACCENT,
                         font=("Helvetica", 10, "bold"), relief=tk.FLAT)
        style.map("Custom.Treeview",
                   background=[("selected", FG_ACCENT)],
                   foreground=[("selected", BG_DARK)])

        self._tree = ttk.Treeview(
            table_frame, columns=self.COLUMNS, show="headings",
            style="Custom.Treeview", selectmode="browse"
        )

        col_widths = [80, 160, 160, 80, 90]
        for col, w in zip(self.COLUMNS, col_widths):
            self._tree.heading(col, text=col,
                                command=lambda c=col: self._sort_tree(c))
            self._tree.column(col, width=w, anchor=tk.CENTER)

        vsb = ttk.Scrollbar(table_frame, orient=tk.VERTICAL,
                              command=self._tree.yview)
        self._tree.configure(yscrollcommand=vsb.set)
        self._tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Tag colours per protocol
        for proto, colour in PROTO_COLOURS.items():
            self._tree.tag_configure(proto, foreground=colour)

        # ---- Bottom stats area ----
        bottom = tk.Frame(pane, bg=BG_DARK)
        pane.add(bottom, minsize=160)

        left_stats = tk.Frame(bottom, bg=BG_PANEL, padx=10, pady=8)
        left_stats.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 3), pady=4)

        right_stats = tk.Frame(bottom, bg=BG_PANEL, padx=10, pady=8)
        right_stats.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(3, 0), pady=4)

        self._build_stats_panel(left_stats)
        self._build_talkers_panel(right_stats)

    def _build_stats_panel(self, parent: tk.Frame) -> None:
        """Live statistics labels."""
        tk.Label(parent, text="Live Statistics", bg=BG_PANEL,
                  fg=FG_ACCENT, font=("Helvetica", 11, "bold")).pack(anchor=tk.W)
        ttk.Separator(parent, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=4)

        self._stat_vars = {
            "Total Packets": tk.StringVar(value="0"),
            "TCP": tk.StringVar(value="0"),
            "UDP": tk.StringVar(value="0"),
            "ICMP": tk.StringVar(value="0"),
            "OTHER": tk.StringVar(value="0"),
            "Total Data": tk.StringVar(value="0 B"),
            "Avg Pkt Size": tk.StringVar(value="0 B"),
        }

        label_colours = {
            "TCP": FG_ACCENT, "UDP": FG_GREEN,
            "ICMP": FG_YELLOW, "OTHER": FG_MAUVE,
        }

        for key, var in self._stat_vars.items():
            row = tk.Frame(parent, bg=BG_PANEL)
            row.pack(fill=tk.X, pady=1)
            colour = label_colours.get(key, FG_WHITE)
            tk.Label(row, text=f"{key}:", bg=BG_PANEL,
                      fg=colour, font=("Helvetica", 9), width=14,
                      anchor=tk.W).pack(side=tk.LEFT)
            tk.Label(row, textvariable=var, bg=BG_PANEL,
                      fg=FG_WHITE, font=("Courier New", 9, "bold"),
                      anchor=tk.W).pack(side=tk.LEFT)

    def _build_talkers_panel(self, parent: tk.Frame) -> None:
        """Top talkers list."""
        tk.Label(parent, text="Top Source IPs", bg=BG_PANEL,
                  fg=FG_ACCENT, font=("Helvetica", 11, "bold")).pack(anchor=tk.W)
        ttk.Separator(parent, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=4)

        self._talkers_text = scrolledtext.ScrolledText(
            parent, bg=BG_MID, fg=FG_WHITE,
            font=("Courier New", 9), height=6, state=tk.DISABLED,
            relief=tk.FLAT, wrap=tk.NONE
        )
        self._talkers_text.pack(fill=tk.BOTH, expand=True)

    def _build_status_bar(self) -> None:
        """Status bar at the bottom of the window."""
        bar = tk.Frame(self.root, bg=BG_MID, pady=3)
        bar.pack(fill=tk.X, side=tk.BOTTOM)
        self._status_var = tk.StringVar(value="Ready. Select an interface and press Start.")
        tk.Label(bar, textvariable=self._status_var, bg=BG_MID,
                  fg=FG_WHITE, font=("Helvetica", 9),
                  anchor=tk.W, padx=8).pack(side=tk.LEFT)

    # ------------------------------------------------------------------
    # Sniffer controls
    # ------------------------------------------------------------------

    def _start_sniffing(self) -> None:
        """Create and start the PacketSniffer."""
        iface = self._iface_var.get().strip()
        if not iface:
            messagebox.showwarning("No Interface", "Please select a network interface.")
            return

        self.history.clear()
        self.queue.clear()
        self._tree.delete(*self._tree.get_children())
        self._reset_stat_labels()

        self._sniffer = PacketSniffer(
            interface=iface,
            queue=self.queue,
            history=self.history,
            callback=self._on_packet_received,
        )
        self._sniffer.start()
        self._sniffing = True

        self._btn_start.config(state=tk.DISABLED)
        self._btn_stop.config(state=tk.NORMAL)
        self._status_var.set(f"Sniffing on {iface} …")

    def _stop_sniffing(self) -> None:
        """Stop the running sniffer."""
        if self._sniffer:
            self._sniffer.stop()
        self._sniffing = False
        self._btn_start.config(state=tk.NORMAL)
        self._btn_stop.config(state=tk.DISABLED)

        mode = " [Simulation Mode]" if (self._sniffer and self._sniffer._simulation_mode) else ""
        self._status_var.set(
            f"Stopped. {self.history.count()} packets captured.{mode}"
        )
        self._sim_label.config(text="")

    def _clear_data(self) -> None:
        """Clear all captured data and reset the display."""
        if self._sniffing:
            self._stop_sniffing()
        self.history.clear()
        self.queue.clear()
        self._tree.delete(*self._tree.get_children())
        self._reset_stat_labels()
        self._update_talkers()
        self._status_var.set("Data cleared.")

    # ------------------------------------------------------------------
    # Packet callback (called from sniffer thread)
    # ------------------------------------------------------------------

    def _on_packet_received(self, packet: Packet) -> None:
        """
        Thread-safe callback invoked by the sniffer for each packet.

        Buffers packets so the main thread can insert them into the GUI
        during the periodic update cycle.

        Args:
            packet: The newly captured Packet.
        """
        with self._lock:
            self._pending_packets.append(packet)

        # Show simulation mode badge after first simulated packet
        if self._sniffer and self._sniffer._simulation_mode:
            self.root.after(0, lambda: self._sim_label.config(
                text="⚠ Simulation Mode (no root / interface)"
            ))

    # ------------------------------------------------------------------
    # Periodic GUI update
    # ------------------------------------------------------------------

    def _schedule_update(self) -> None:
        """Schedule the next GUI refresh."""
        self.root.after(self.UPDATE_INTERVAL_MS, self._periodic_update)

    def _periodic_update(self) -> None:
        """Flush pending packets into the tree and refresh statistics."""
        with self._lock:
            batch = self._pending_packets[:]
            self._pending_packets.clear()

        if batch:
            self._update_statistics()
            self._update_talkers()
            # Only add new rows to the tree when no filter is active
            if not self._filter_active:
                for packet in batch:
                    self._insert_packet_row(packet)
                # Auto-scroll to bottom
                children = self._tree.get_children()
                if children:
                    self._tree.see(children[-1])

        self._schedule_update()

    def _insert_packet_row(self, packet: Packet) -> None:
        """
        Insert a single packet into the Treeview.

        Args:
            packet: Packet to display.
        """
        row = packet_to_display_row(packet)
        tag = packet.protocol if packet.protocol in PROTO_COLOURS else "OTHER"
        self._tree.insert("", tk.END, values=row, tags=(tag,))

        # Cap the displayed rows at 2000 to maintain UI performance
        children = self._tree.get_children()
        if len(children) > 2000:
            self._tree.delete(children[0])

    def _update_statistics(self) -> None:
        """Refresh the statistics panel labels."""
        stats = self.analyzer.protocol_statistics()
        total = self.history.count()

        self._stat_vars["Total Packets"].set(str(total))
        for proto in ("TCP", "UDP", "ICMP", "OTHER"):
            self._stat_vars[proto].set(str(stats.get(proto, 0)))

        self._stat_vars["Total Data"].set(format_bytes(self.analyzer.total_bytes()))
        avg = self.analyzer.average_packet_size()
        self._stat_vars["Avg Pkt Size"].set(f"{avg:.1f} B")

    def _update_talkers(self) -> None:
        """Refresh the top source IPs panel."""
        talkers = self.analyzer.top_source_ips(n=8)
        self._talkers_text.config(state=tk.NORMAL)
        self._talkers_text.delete("1.0", tk.END)
        for ip, count in talkers:
            self._talkers_text.insert(tk.END, f"  {ip:<20} {count:>6} pkts\n")
        self._talkers_text.config(state=tk.DISABLED)

    def _reset_stat_labels(self) -> None:
        """Reset all statistic variables to zero."""
        for key in self._stat_vars:
            self._stat_vars[key].set("0")
        self._stat_vars["Total Data"].set("0 B")
        self._stat_vars["Avg Pkt Size"].set("0 B")

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def _apply_filter(self) -> None:
        """
        Filter the Treeview based on current filter controls.

        IP match modes:
            Any -> packet matches if IP appears in src OR dst
            Src -> packet matches only if IP appears in src
            Dst -> packet matches only if IP appears in dst
        """
        proto = self._filter_proto.get()
        if proto == "ALL":
            proto = ""

        ip = self._filter_ip.get().strip()
        ip_mode = self._ip_mode.get()   # "Any", "Src", or "Dst"

        # Validate size fields — show red hint if invalid
        min_size = 0
        max_size = 0
        size_error = False

        raw_min = self._filter_min_size.get().strip()
        raw_max = self._filter_max_size.get().strip()

        if raw_min:
            try:
                min_size = int(raw_min)
                if min_size < 0:
                    raise ValueError
            except ValueError:
                self._status_var.set("⚠ Min Size must be a positive integer.")
                size_error = True

        if raw_max:
            try:
                max_size = int(raw_max)
                if max_size < 0:
                    raise ValueError
            except ValueError:
                self._status_var.set("⚠ Max Size must be a positive integer.")
                size_error = True

        if not size_error and min_size > 0 and max_size > 0 and min_size > max_size:
            self._status_var.set("⚠ Min Size cannot be greater than Max Size.")
            size_error = True

        if size_error:
            return

        # Build the filtered list manually so IP mode (Any/Src/Dst) works correctly
        results = self.history.get_all()

        if proto:
            results = [p for p in results if p.protocol == proto.upper()]

        if ip:
            if ip_mode == "Src":
                results = [p for p in results if ip in p.src_ip]
            elif ip_mode == "Dst":
                results = [p for p in results if ip in p.dst_ip]
            else:  # "Any" — match src OR dst
                results = [p for p in results if ip in p.src_ip or ip in p.dst_ip]

        if min_size > 0:
            results = [p for p in results if p.length >= min_size]

        if max_size > 0:
            results = [p for p in results if p.length <= max_size]

        # Mark filter as active so _periodic_update stops adding live rows
        self._filter_active = True

        # Rebuild tree with filtered results
        self._tree.delete(*self._tree.get_children())
        for packet in results:
            self._insert_packet_row(packet)

        total = self.history.count()
        found = len(results)
        parts = []
        if proto:
            parts.append(f"proto={proto}")
        if ip:
            parts.append(f"ip({ip_mode})={ip}")
        if min_size:
            parts.append(f"min={min_size}B")
        if max_size:
            parts.append(f"max={max_size}B")
        criteria = ", ".join(parts) if parts else "none"
        self._status_var.set(
            f"Filter [{criteria}]: {found} / {total} packets shown."
        )

    def _reset_filter(self) -> None:
        """Clear all filters, reload the full history, and resume live updates."""
        self._filter_proto.set("ALL")
        self._filter_ip.set("")
        self._filter_min_size.set("")
        self._filter_max_size.set("")
        if hasattr(self, "_ip_mode"):
            self._ip_mode.set("Any")

        # Deactivate filter so live updates resume
        self._filter_active = False

        self._tree.delete(*self._tree.get_children())
        for packet in self.history.get_all()[-2000:]:
            self._insert_packet_row(packet)

        # Scroll to bottom
        children = self._tree.get_children()
        if children:
            self._tree.see(children[-1])

        self._status_var.set("Filter reset. Showing all packets.")

    # ------------------------------------------------------------------
    # Column sort
    # ------------------------------------------------------------------

    _sort_state = {}

    def _sort_tree(self, column: str) -> None:
        """
        Sort the Treeview by the clicked column header.

        Toggles ascending / descending on repeated clicks.

        Args:
            column: Column name string.
        """
        ascending = not self._sort_state.get(column, False)
        self._sort_state[column] = ascending

        col_map = {
            "Time": "timestamp",
            "Source IP": "src_ip",
            "Destination IP": "dst_ip",
            "Protocol": "protocol",
            "Length (B)": "length",
        }
        attr = col_map.get(column)
        if attr is None:
            return

        packets = self.history.get_all()
        sorted_packets = sorted(
            packets, key=lambda p: getattr(p, attr), reverse=not ascending
        )

        self._tree.delete(*self._tree.get_children())
        for packet in sorted_packets[-2000:]:
            self._insert_packet_row(packet)