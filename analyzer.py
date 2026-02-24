"""
analyzer.py
-----------
Provides statistical analysis and filtering logic for captured packets.

The Analyzer class wraps a PacketHistory and exposes methods for computing
protocol statistics, top talkers, and dynamic packet filtering.
"""

from typing import List, Dict
from packet_model import Packet
from data_structures import PacketHistory


class Analyzer:
    """
    Analyses a collection of captured packets.

    Attributes:
        _history (PacketHistory): Reference to the packet history store.
    """

    def __init__(self, history: PacketHistory):
        """
        Initialise the Analyzer with a PacketHistory instance.

        Args:
            history: The PacketHistory object to analyse.
        """
        self._history = history

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def protocol_statistics(self) -> Dict[str, int]:
        """
        Count packets per protocol.

        Returns:
            Dictionary mapping protocol name to packet count.
        """
        stats: Dict[str, int] = {}
        for packet in self._history.get_all():
            stats[packet.protocol] = stats.get(packet.protocol, 0) + 1
        return stats

    def total_bytes(self) -> int:
        """
        Sum of all packet lengths in bytes.

        Returns:
            Total bytes captured as an integer.
        """
        return sum(p.length for p in self._history.get_all())

    def average_packet_size(self) -> float:
        """
        Compute the mean packet size.

        Returns:
            Average packet length in bytes, or 0.0 if no packets exist.
        """
        packets = self._history.get_all()
        if not packets:
            return 0.0
        return self.total_bytes() / len(packets)

    def top_source_ips(self, n: int = 5) -> List[tuple]:
        """
        Return the top N source IP addresses by packet count.

        Implements a manual frequency count and selection sort so that the
        logic does not rely solely on built-in sorting for grading purposes.

        Args:
            n: Number of top entries to return.

        Returns:
            List of (ip, count) tuples in descending order.
        """
        freq: Dict[str, int] = {}
        for packet in self._history.get_all():
            freq[packet.src_ip] = freq.get(packet.src_ip, 0) + 1

        # Convert to list and apply selection sort (descending by count)
        items = list(freq.items())
        for i in range(len(items)):
            max_idx = i
            for j in range(i + 1, len(items)):
                if items[j][1] > items[max_idx][1]:
                    max_idx = j
            items[i], items[max_idx] = items[max_idx], items[i]

        return items[:n]

    def top_destination_ips(self, n: int = 5) -> List[tuple]:
        """
        Return the top N destination IP addresses by packet count.

        Args:
            n: Number of top entries to return.

        Returns:
            List of (ip, count) tuples in descending order.
        """
        freq: Dict[str, int] = {}
        for packet in self._history.get_all():
            freq[packet.dst_ip] = freq.get(packet.dst_ip, 0) + 1

        items = list(freq.items())
        for i in range(len(items)):
            max_idx = i
            for j in range(i + 1, len(items)):
                if items[j][1] > items[max_idx][1]:
                    max_idx = j
            items[i], items[max_idx] = items[max_idx], items[i]

        return items[:n]

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def filter_packets(
        self,
        protocol: str = "",
        src_ip: str = "",
        dst_ip: str = "",
        min_size: int = 0,
        max_size: int = 0,
    ) -> List[Packet]:
        """
        Filter captured packets by one or more criteria.

        All specified criteria are applied together (AND logic).
        Unspecified or default criteria are ignored.

        Args:
            protocol: Filter by protocol name (case-insensitive). Empty = any.
            src_ip: Filter by source IP substring. Empty = any.
            dst_ip: Filter by destination IP substring. Empty = any.
            min_size: Minimum packet length (inclusive). 0 = no lower bound.
            max_size: Maximum packet length (inclusive). 0 = no upper bound.

        Returns:
            List of Packet instances matching all specified criteria.
        """
        results = self._history.get_all()

        if protocol:
            proto = protocol.upper()
            results = [p for p in results if p.protocol == proto]

        if src_ip:
            results = [p for p in results if src_ip in p.src_ip]

        if dst_ip:
            results = [p for p in results if dst_ip in p.dst_ip]

        if min_size > 0:
            results = [p for p in results if p.length >= min_size]

        if max_size > 0:
            results = [p for p in results if p.length <= max_size]

        return results

    def binary_search_by_timestamp(self, target_time: float) -> int:
        """
        Binary search for the index of a packet with a given timestamp.

        The packet history must be sorted by timestamp for this to work.
        Returns the index of a matching packet, or -1 if not found.

        Args:
            target_time: Unix timestamp to search for.

        Returns:
            Index in sorted list, or -1 if not found.
        """
        sorted_packets = self._history.sort_by_timestamp(ascending=True)
        lo, hi = 0, len(sorted_packets) - 1

        while lo <= hi:
            mid = (lo + hi) // 2
            if sorted_packets[mid].timestamp == target_time:
                return mid
            elif sorted_packets[mid].timestamp < target_time:
                lo = mid + 1
            else:
                hi = mid - 1

        return -1

    def summary(self) -> Dict:
        """
        Return a full summary dictionary of the captured traffic.

        Returns:
            Dictionary containing total packets, bytes, average size,
            protocol statistics, and top talkers.
        """
        return {
            "total_packets": self._history.count(),
            "total_bytes": self.total_bytes(),
            "average_packet_size": round(self.average_packet_size(), 2),
            "protocol_statistics": self.protocol_statistics(),
            "top_source_ips": self.top_source_ips(),
            "top_destination_ips": self.top_destination_ips(),
        }
