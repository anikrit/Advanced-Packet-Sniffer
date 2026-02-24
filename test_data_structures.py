"""
test_data_structures.py
-----------------------
Unit tests for PacketQueue and PacketHistory.
"""

import time
import unittest
import sys
import os

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from packet_model import Packet
from data_structures import PacketQueue, PacketHistory


def make_packet(src="1.1.1.1", dst="2.2.2.2", proto="TCP",
                length=100, ts=None) -> Packet:
    """Helper to create a Packet with sensible defaults."""
    return Packet(src, dst, proto, length, timestamp=ts or time.time())


# ===========================================================================
# PacketQueue tests
# ===========================================================================

class TestPacketQueueBasic(unittest.TestCase):
    """Basic enqueue / dequeue behaviour."""

    def setUp(self):
        self.q = PacketQueue(capacity=5)

    def test_new_queue_is_empty(self):
        self.assertTrue(self.q.is_empty())

    def test_size_zero_on_init(self):
        self.assertEqual(self.q.size(), 0)

    def test_enqueue_increases_size(self):
        self.q.enqueue(make_packet())
        self.assertEqual(self.q.size(), 1)

    def test_dequeue_returns_packet(self):
        p = make_packet()
        self.q.enqueue(p)
        result = self.q.dequeue()
        self.assertEqual(result, p)

    def test_dequeue_decreases_size(self):
        self.q.enqueue(make_packet())
        self.q.dequeue()
        self.assertEqual(self.q.size(), 0)

    def test_dequeue_empty_returns_none(self):
        self.assertIsNone(self.q.dequeue())

    def test_peek_does_not_remove(self):
        p = make_packet()
        self.q.enqueue(p)
        peeked = self.q.peek()
        self.assertEqual(peeked, p)
        self.assertEqual(self.q.size(), 1)

    def test_peek_empty_returns_none(self):
        self.assertIsNone(self.q.peek())

    def test_is_full_at_capacity(self):
        for _ in range(5):
            self.q.enqueue(make_packet())
        self.assertTrue(self.q.is_full())

    def test_overflow_drops_oldest(self):
        """When capacity exceeded the oldest entry is silently discarded."""
        packets = [make_packet(src=f"10.0.0.{i}") for i in range(6)]
        for p in packets:
            self.q.enqueue(p)
        self.assertEqual(self.q.size(), 5)
        # The oldest packet (index 0) should have been dropped
        remaining = self.q.to_list()
        self.assertNotIn(packets[0], remaining)

    def test_fifo_order(self):
        """Packets should be dequeued in FIFO order."""
        p1, p2, p3 = make_packet(src="A"), make_packet(src="B"), make_packet(src="C")
        for p in (p1, p2, p3):
            self.q.enqueue(p)
        self.assertEqual(self.q.dequeue(), p1)
        self.assertEqual(self.q.dequeue(), p2)
        self.assertEqual(self.q.dequeue(), p3)

    def test_clear_empties_queue(self):
        for _ in range(3):
            self.q.enqueue(make_packet())
        self.q.clear()
        self.assertTrue(self.q.is_empty())

    def test_to_list_snapshot(self):
        p1, p2 = make_packet(src="X"), make_packet(src="Y")
        self.q.enqueue(p1)
        self.q.enqueue(p2)
        snap = self.q.to_list()
        self.assertEqual(snap, [p1, p2])

    def test_len_dunder(self):
        self.q.enqueue(make_packet())
        self.assertEqual(len(self.q), 1)

    def test_enqueue_wrong_type_raises(self):
        with self.assertRaises(TypeError):
            self.q.enqueue("not a packet")


# ===========================================================================
# PacketHistory tests
# ===========================================================================

class TestPacketHistoryBasic(unittest.TestCase):
    """Basic add / retrieval behaviour."""

    def setUp(self):
        self.h = PacketHistory()

    def test_empty_on_init(self):
        self.assertEqual(self.h.count(), 0)

    def test_add_increases_count(self):
        self.h.add(make_packet())
        self.assertEqual(self.h.count(), 1)

    def test_get_all_returns_copy(self):
        p = make_packet()
        self.h.add(p)
        lst = self.h.get_all()
        self.assertIn(p, lst)
        lst.clear()
        self.assertEqual(self.h.count(), 1)  # internal list unchanged

    def test_clear_removes_all(self):
        for _ in range(5):
            self.h.add(make_packet())
        self.h.clear()
        self.assertEqual(self.h.count(), 0)

    def test_add_wrong_type_raises(self):
        with self.assertRaises(TypeError):
            self.h.add(42)


class TestPacketHistorySearch(unittest.TestCase):
    """Search methods on PacketHistory."""

    def setUp(self):
        self.h = PacketHistory()
        self.p_tcp = make_packet(src="10.0.0.1", dst="10.0.0.2", proto="TCP")
        self.p_udp = make_packet(src="10.0.0.3", dst="10.0.0.4", proto="UDP")
        self.p_icmp = make_packet(src="10.0.0.1", dst="10.0.0.5", proto="ICMP")
        for p in (self.p_tcp, self.p_udp, self.p_icmp):
            self.h.add(p)

    def test_search_by_src_ip_found(self):
        results = self.h.search_by_src_ip("10.0.0.1")
        self.assertEqual(len(results), 2)
        self.assertIn(self.p_tcp, results)
        self.assertIn(self.p_icmp, results)

    def test_search_by_src_ip_not_found(self):
        results = self.h.search_by_src_ip("99.99.99.99")
        self.assertEqual(results, [])

    def test_search_by_dst_ip(self):
        results = self.h.search_by_dst_ip("10.0.0.4")
        self.assertEqual(results, [self.p_udp])

    def test_search_by_protocol_tcp(self):
        results = self.h.search_by_protocol("TCP")
        self.assertEqual(results, [self.p_tcp])

    def test_search_by_protocol_case_insensitive(self):
        results = self.h.search_by_protocol("udp")
        self.assertEqual(results, [self.p_udp])

    def test_search_by_ip_src_or_dst(self):
        """search_by_ip should match either src or dst."""
        results = self.h.search_by_ip("10.0.0.5")
        self.assertEqual(results, [self.p_icmp])


class TestPacketHistorySort(unittest.TestCase):
    """Sorting methods on PacketHistory."""

    def setUp(self):
        self.h = PacketHistory()
        base = time.time()
        self.p1 = make_packet(src="B", proto="UDP", length=300, ts=base + 2)
        self.p2 = make_packet(src="A", proto="TCP", length=100, ts=base + 1)
        self.p3 = make_packet(src="C", proto="ICMP", length=200, ts=base + 3)
        for p in (self.p1, self.p2, self.p3):
            self.h.add(p)

    def test_sort_by_timestamp_ascending(self):
        sorted_pkts = self.h.sort_by_timestamp(ascending=True)
        times = [p.timestamp for p in sorted_pkts]
        self.assertEqual(times, sorted(times))

    def test_sort_by_timestamp_descending(self):
        sorted_pkts = self.h.sort_by_timestamp(ascending=False)
        times = [p.timestamp for p in sorted_pkts]
        self.assertEqual(times, sorted(times, reverse=True))

    def test_sort_by_size_ascending(self):
        sorted_pkts = self.h.sort_by_size(ascending=True)
        sizes = [p.length for p in sorted_pkts]
        self.assertEqual(sizes, [100, 200, 300])

    def test_sort_by_size_descending(self):
        sorted_pkts = self.h.sort_by_size(ascending=False)
        sizes = [p.length for p in sorted_pkts]
        self.assertEqual(sizes, [300, 200, 100])

    def test_sort_by_protocol_alphabetical(self):
        sorted_pkts = self.h.sort_by_protocol()
        protos = [p.protocol for p in sorted_pkts]
        self.assertEqual(protos, sorted(protos))

    def test_sort_by_src_ip_alphabetical(self):
        sorted_pkts = self.h.sort_by_src_ip()
        ips = [p.src_ip for p in sorted_pkts]
        self.assertEqual(ips, sorted(ips))

    def test_sort_does_not_mutate_history(self):
        """Sorting should return a new list without modifying stored order."""
        original_order = [p.src_ip for p in self.h.get_all()]
        self.h.sort_by_src_ip()
        after_order = [p.src_ip for p in self.h.get_all()]
        self.assertEqual(original_order, after_order)


if __name__ == "__main__":
    unittest.main()
