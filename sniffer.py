"""
sniffer.py
----------
Packet capture engine.

Captures network packets on a specified interface using a raw socket.
Falls back to a demo/simulation mode when run without root privileges
or when the interface is unavailable, so the GUI remains usable for
demonstration and testing purposes.

The sniffer runs in a daemon thread and places captured Packet objects
into both a PacketQueue (bounded buffer) and a PacketHistory (full log).
A caller-supplied callback is invoked for each packet so the GUI can
update in real time.
"""

import socket
import struct
import threading
import time
import logging
import random
from typing import Callable, Optional

from packet_model import Packet
from data_structures import PacketQueue, PacketHistory
from utils import get_protocol_name, parse_ipv4_packet, parse_ethernet_frame

logger = logging.getLogger(__name__)


class PacketSniffer:
    """
    Captures network packets on a given interface.

    Attributes:
        interface (str): Network interface name (e.g. 'eth0').
        queue (PacketQueue): Bounded buffer for live display.
        history (PacketHistory): Full history of captured packets.
        _running (bool): Internal flag controlling the capture loop.
        _thread (threading.Thread): Background capture thread.
        _callback (Callable): Called with each new Packet.
        _simulation_mode (bool): True when real capture is unavailable.
    """

    # A pool of plausible IP addresses for simulation mode
    _SIM_IPS = [
        "192.168.1.1", "192.168.1.100", "192.168.1.101",
        "10.0.0.1", "10.0.0.50", "8.8.8.8", "8.8.4.4",
        "172.16.0.1", "1.1.1.1", "93.184.216.34",
    ]
    _SIM_PROTOCOLS = ["TCP", "UDP", "ICMP", "OTHER"]
    _SIM_PROTO_WEIGHTS = [0.5, 0.3, 0.15, 0.05]

    def __init__(
        self,
        interface: str,
        queue: PacketQueue,
        history: PacketHistory,
        callback: Optional[Callable[[Packet], None]] = None,
    ):
        """
        Initialise the sniffer.

        Args:
            interface: Network interface to listen on.
            queue: PacketQueue buffer to receive packets.
            history: PacketHistory store to receive packets.
            callback: Optional function called with each new Packet.
        """
        self.interface = interface
        self.queue = queue
        self.history = history
        self._callback = callback
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._simulation_mode = False

    def start(self) -> None:
        """
        Start packet capture in a background daemon thread.

        Attempts real raw-socket capture first; switches to simulation
        mode if root privileges are not available.
        """
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()
        logger.info("Sniffer started on interface: %s", self.interface)

    def stop(self) -> None:
        """Signal the capture loop to stop and wait for the thread to finish."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        logger.info("Sniffer stopped.")

    def is_running(self) -> bool:
        """Return True if the capture loop is active."""
        return self._running

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _dispatch(self, packet: Packet) -> None:
        """
        Store a packet and invoke the callback.

        Args:
            packet: Newly captured or simulated Packet.
        """
        self.queue.enqueue(packet)
        self.history.add(packet)
        if self._callback:
            try:
                self._callback(packet)
            except Exception as exc:
                logger.warning("Callback raised exception: %s", exc)

    def _capture_loop(self) -> None:
        """Main loop: try real capture, fall back to simulation."""
        try:
            self._real_capture_loop()
        except (PermissionError, OSError, AttributeError) as exc:
            logger.warning(
                "Real capture unavailable (%s: %s). Switching to simulation mode.",
                type(exc).__name__, exc
            )
            self._simulation_mode = True
            self._simulation_loop()

    def _real_capture_loop(self) -> None:
        """
        Capture real packets using a raw AF_PACKET socket (Linux only).

        Raises:
            AttributeError: On Windows where AF_PACKET does not exist.
            PermissionError: If the process does not have CAP_NET_RAW.
            OSError: If the interface does not exist.
        """
        if not hasattr(socket, "AF_PACKET"):
            raise AttributeError(
                "AF_PACKET is not available on this platform (Windows). "
                "Simulation mode will be used instead."
            )
        raw_sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)
        )
        raw_sock.bind((self.interface, 0))
        raw_sock.settimeout(1.0)

        logger.info("Real capture mode active on %s", self.interface)

        while self._running:
            try:
                raw_data, _ = raw_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            packet = self._parse_raw(raw_data)
            if packet:
                self._dispatch(packet)

        raw_sock.close()

    def _parse_raw(self, raw_data: bytes) -> Optional[Packet]:
        """
        Parse raw Ethernet frame bytes into a Packet object.

        Args:
            raw_data: Raw bytes from the socket.

        Returns:
            Packet instance or None if parsing fails.
        """
        eth = parse_ethernet_frame(raw_data)
        if eth is None:
            return None

        _, _, eth_proto, payload = eth

        # Only process IPv4 frames (EtherType 0x0800)
        if eth_proto != 0x0800:
            return None

        ip = parse_ipv4_packet(payload)
        if ip is None:
            return None

        _, _, _, proto_num, src_ip, dst_ip, _ = ip
        protocol = get_protocol_name(proto_num)
        length = len(raw_data)
        summary = f"{src_ip} -> {dst_ip} [{protocol}] {length}B"

        return Packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            length=length,
            raw_summary=summary,
        )

    def _simulation_loop(self) -> None:
        """
        Generate simulated packets for demonstration/testing purposes.

        Produces random but realistic-looking Packet objects at a
        variable rate without requiring root privileges.
        """
        logger.info("Simulation mode active.")
        while self._running:
            src = random.choice(self._SIM_IPS)
            dst = random.choice([ip for ip in self._SIM_IPS if ip != src])
            proto = random.choices(
                self._SIM_PROTOCOLS, weights=self._SIM_PROTO_WEIGHTS, k=1
            )[0]
            length = random.randint(40, 1500)
            summary = f"[SIM] {src} -> {dst} [{proto}] {length}B"

            packet = Packet(
                src_ip=src,
                dst_ip=dst,
                protocol=proto,
                length=length,
                raw_summary=summary,
            )
            self._dispatch(packet)

            # Random inter-packet delay between 0.1 and 0.6 seconds
            time.sleep(random.uniform(0.1, 0.6))