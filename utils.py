"""
utils.py
--------
Shared utility functions for the packet analyzer application.
"""

import socket
import struct
import time
from typing import List
from packet_model import Packet


def get_protocol_name(proto_num: int) -> str:
    """
    Map a numeric IP protocol number to a human-readable name.

    Args:
        proto_num: Integer protocol number from the IP header.

    Returns:
        String protocol name: 'TCP', 'UDP', 'ICMP', or 'OTHER'.
    """
    mapping = {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
    }
    return mapping.get(proto_num, "OTHER")


def get_available_interfaces() -> List[str]:
    """
    Return a list of available network interface names on the system.

    Works on both Linux (reads /proc/net/dev) and Windows (uses ipconfig).

    Returns:
        List of interface name strings.
    """
    interfaces = []

    # --- Linux ---
    try:
        with open("/proc/net/dev", "r") as f:
            lines = f.readlines()
        for line in lines[2:]:
            iface = line.split(":")[0].strip()
            if iface:
                interfaces.append(iface)
        if interfaces:
            return interfaces
    except Exception:
        pass

    # --- Windows: parse ipconfig output ---
    try:
        import subprocess
        result = subprocess.run(
            ["ipconfig"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            # ipconfig lines like "Ethernet adapter Ethernet:" or
            # "Wireless LAN adapter Wi-Fi:"
            if line.endswith(":") and "adapter" in line.lower():
                # Extract the adapter name (everything after last space before colon)
                name = line.rstrip(":").split("adapter")[-1].strip()
                if name:
                    interfaces.append(name)
    except Exception:
        pass

    # --- Fallback ---
    if not interfaces:
        import platform
        if platform.system() == "Windows":
            interfaces = ["Ethernet", "Wi-Fi", "Loopback Pseudo-Interface 1"]
        else:
            interfaces = ["eth0", "lo"]

    return interfaces


def format_bytes(num_bytes: int) -> str:
    """
    Convert a byte count to a human-readable string with units.

    Args:
        num_bytes: Number of bytes.

    Returns:
        Formatted string such as '1.23 KB' or '4.56 MB'.
    """
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 ** 2:
        return f"{num_bytes / 1024:.2f} KB"
    elif num_bytes < 1024 ** 3:
        return f"{num_bytes / 1024 ** 2:.2f} MB"
    else:
        return f"{num_bytes / 1024 ** 3:.2f} GB"


def format_timestamp(ts: float) -> str:
    """
    Format a Unix timestamp as a readable date-time string.

    Args:
        ts: Unix timestamp (float).

    Returns:
        Formatted string: 'YYYY-MM-DD HH:MM:SS'.
    """
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def parse_ethernet_frame(raw_data: bytes):
    """
    Parse a raw Ethernet frame and return its components.

    Args:
        raw_data: Raw bytes from the socket.

    Returns:
        Tuple (dst_mac, src_mac, eth_proto, payload) or None on error.
    """
    try:
        dst_mac = raw_data[0:6]
        src_mac = raw_data[6:12]
        eth_proto = struct.unpack("!H", raw_data[12:14])[0]
        payload = raw_data[14:]
        return dst_mac, src_mac, eth_proto, payload
    except Exception:
        return None


def parse_ipv4_packet(raw_data: bytes):
    """
    Parse a raw IPv4 packet header.

    Args:
        raw_data: Raw bytes starting at the IP header.

    Returns:
        Tuple (version, header_len, ttl, proto, src_ip, dst_ip, payload)
        or None on error.
    """
    try:
        version_ihl = raw_data[0]
        version = version_ihl >> 4
        ihl = (version_ihl & 0xF) * 4
        ttl, proto = raw_data[8], raw_data[9]
        src_ip = socket.inet_ntoa(raw_data[12:16])
        dst_ip = socket.inet_ntoa(raw_data[16:20])
        payload = raw_data[ihl:]
        return version, ihl, ttl, proto, src_ip, dst_ip, payload
    except Exception:
        return None


def packet_to_display_row(packet: Packet) -> tuple:
    """
    Convert a Packet to a tuple suitable for display in a Tkinter Treeview.

    Args:
        packet: Packet instance.

    Returns:
        Tuple (time, src_ip, dst_ip, protocol, length).
    """
    return (
        packet.formatted_time(),
        packet.src_ip,
        packet.dst_ip,
        packet.protocol,
        str(packet.length),
    )