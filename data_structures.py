"""
data_structures.py
------------------
Custom data structures used for packet buffering and history management.

Implements:
    - PacketQueue: A fixed-capacity circular queue for buffering captured packets.
    - PacketHistory: A record of all captured packets supporting search and sort.
"""

from collections import deque
from typing import List, Optional
from packet_model import Packet


class PacketQueue:
    """
    A thread-safe circular queue for buffering captured packets.

    Uses collections.deque with a maximum length so that once the buffer
    is full the oldest packet is automatically discarded.

    Attributes:
        _buffer (deque): Internal deque acting as the circular buffer.
        _capacity (int): Maximum number of packets the queue can hold.
    """

    def __init__(self, capacity: int = 1000):
        """
        Initialise the packet queue.

        Args:
            capacity: Maximum number of packets to store (default 1000).
        """
        self._capacity = capacity
        self._buffer: deque = deque(maxlen=capacity)

    def enqueue(self, packet: Packet) -> None:
        """
        Add a packet to the rear of the queue.

        If the queue is at capacity the oldest packet is silently removed.

        Args:
            packet: The Packet instance to enqueue.
        """
        if not isinstance(packet, Packet):
            raise TypeError(f"Expected Packet instance, got {type(packet)}")
        self._buffer.append(packet)

    def dequeue(self) -> Optional[Packet]:
        """
        Remove and return the packet at the front of the queue.

        Returns:
            Packet at the front, or None if the queue is empty.
        """
        if self.is_empty():
            return None
        return self._buffer.popleft()

    def peek(self) -> Optional[Packet]:
        """
        Return the front packet without removing it.

        Returns:
            Front Packet, or None if empty.
        """
        if self.is_empty():
            return None
        return self._buffer[0]

    def is_empty(self) -> bool:
        """Return True if the queue contains no packets."""
        return len(self._buffer) == 0

    def is_full(self) -> bool:
        """Return True if the queue has reached its capacity."""
        return len(self._buffer) == self._capacity

    def size(self) -> int:
        """Return the current number of packets in the queue."""
        return len(self._buffer)

    def clear(self) -> None:
        """Remove all packets from the queue."""
        self._buffer.clear()

    def to_list(self) -> List[Packet]:
        """
        Return a snapshot list of all queued packets (oldest first).

        Returns:
            List of Packet instances.
        """
        return list(self._buffer)

    def __len__(self) -> int:
        return len(self._buffer)

    def __repr__(self) -> str:
        return f"PacketQueue(size={self.size()}, capacity={self._capacity})"


class PacketHistory:
    """
    Stores the complete history of captured packets and provides
    searching and sorting capabilities.

    Attributes:
        _packets (List[Packet]): Master list of all captured packets.
    """

    def __init__(self):
        """Initialise an empty packet history."""
        self._packets: List[Packet] = []

    def add(self, packet: Packet) -> None:
        """
        Append a packet to the history.

        Args:
            packet: Packet to store.
        """
        if not isinstance(packet, Packet):
            raise TypeError(f"Expected Packet instance, got {type(packet)}")
        self._packets.append(packet)

    def get_all(self) -> List[Packet]:
        """Return a copy of all stored packets."""
        return list(self._packets)

    def clear(self) -> None:
        """Remove all packets from history."""
        self._packets.clear()

    def count(self) -> int:
        """Return the total number of packets stored."""
        return len(self._packets)

    # ------------------------------------------------------------------
    # Searching helpers
    # ------------------------------------------------------------------

    def search_by_src_ip(self, ip: str) -> List[Packet]:
        """
        Return all packets whose source IP matches the given address.

        Args:
            ip: IP address string to search for.

        Returns:
            List of matching Packet instances.
        """
        return [p for p in self._packets if p.src_ip == ip]

    def search_by_dst_ip(self, ip: str) -> List[Packet]:
        """
        Return all packets whose destination IP matches the given address.

        Args:
            ip: IP address string to search for.

        Returns:
            List of matching Packet instances.
        """
        return [p for p in self._packets if p.dst_ip == ip]

    def search_by_protocol(self, protocol: str) -> List[Packet]:
        """
        Return all packets of a specific protocol.

        Args:
            protocol: Protocol name string (case-insensitive).

        Returns:
            List of matching Packet instances.
        """
        proto = protocol.upper()
        return [p for p in self._packets if p.protocol == proto]

    def search_by_ip(self, ip: str) -> List[Packet]:
        """
        Return packets where the given IP appears as source or destination.

        Args:
            ip: IP address string.

        Returns:
            List of matching Packet instances.
        """
        return [p for p in self._packets if p.src_ip == ip or p.dst_ip == ip]

    # ------------------------------------------------------------------
    # Sorting helpers (return new sorted list, do not mutate history)
    # ------------------------------------------------------------------

    def sort_by_timestamp(self, ascending: bool = True) -> List[Packet]:
        """
        Return packets sorted by capture timestamp.

        Args:
            ascending: If True (default) oldest packets come first.

        Returns:
            Sorted list of Packet instances.
        """
        return sorted(self._packets, key=lambda p: p.timestamp, reverse=not ascending)

    def sort_by_size(self, ascending: bool = True) -> List[Packet]:
        """
        Return packets sorted by packet length.

        Args:
            ascending: If True smallest packets come first.

        Returns:
            Sorted list of Packet instances.
        """
        return sorted(self._packets, key=lambda p: p.length, reverse=not ascending)

    def sort_by_protocol(self) -> List[Packet]:
        """
        Return packets sorted alphabetically by protocol name.

        Returns:
            Sorted list of Packet instances.
        """
        return sorted(self._packets, key=lambda p: p.protocol)

    def sort_by_src_ip(self) -> List[Packet]:
        """
        Return packets sorted by source IP address string.

        Returns:
            Sorted list of Packet instances.
        """
        return sorted(self._packets, key=lambda p: p.src_ip)

    def __len__(self) -> int:
        return len(self._packets)

    def __repr__(self) -> str:
        return f"PacketHistory(count={self.count()})"
