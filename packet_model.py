"""
packet_model.py
---------------
Defines the Packet data model used throughout the analyzer.
"""

import time


class Packet:
    """
    Represents a single captured network packet.

    Attributes:
        src_ip (str): Source IP address.
        dst_ip (str): Destination IP address.
        protocol (str): Protocol name (TCP, UDP, ICMP, OTHER).
        length (int): Packet size in bytes.
        timestamp (float): Unix timestamp of capture time.
        raw_summary (str): Human-readable summary string.
    """

    def __init__(self, src_ip: str, dst_ip: str, protocol: str,
                 length: int, timestamp: float = None, raw_summary: str = ""):
        """
        Initialise a Packet instance.

        Args:
            src_ip: Source IP address string.
            dst_ip: Destination IP address string.
            protocol: Protocol identifier string.
            length: Packet length in bytes.
            timestamp: Optional Unix timestamp; defaults to current time.
            raw_summary: Optional textual summary of the packet.
        """
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol.upper()
        self.length = length
        self.timestamp = timestamp if timestamp is not None else time.time()
        self.raw_summary = raw_summary

    def to_dict(self) -> dict:
        """
        Convert the packet to a dictionary representation.

        Returns:
            dict: Dictionary with all packet fields.
        """
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "length": self.length,
            "timestamp": self.timestamp,
            "raw_summary": self.raw_summary,
        }

    def formatted_time(self) -> str:
        """
        Return a human-readable timestamp string.

        Returns:
            str: Formatted timestamp.
        """
        return time.strftime("%H:%M:%S", time.localtime(self.timestamp))

    def __repr__(self) -> str:
        return (
            f"Packet(src={self.src_ip}, dst={self.dst_ip}, "
            f"proto={self.protocol}, len={self.length}, "
            f"time={self.formatted_time()})"
        )

    def __eq__(self, other) -> bool:
        if not isinstance(other, Packet):
            return False
        return (
            self.src_ip == other.src_ip
            and self.dst_ip == other.dst_ip
            and self.protocol == other.protocol
            and self.length == other.length
            and self.timestamp == other.timestamp
        )
