"""
test_analyzer.py
----------------
Unit tests for the Analyzer class (statistics and filtering).
"""

import time
import unittest
import sys
import os

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from packet_model import Packet
from data_structures import PacketHistory
from analyzer import Analyzer


def make_packet(src="1.1.1.1", dst="2.2.2.2", proto="TCP",
                length=100, ts=None) -> Packet:
    return Packet(src, dst, proto, length, timestamp=ts or time.time())


class TestAnalyzerStatistics(unittest.TestCase):
    """Tests for statistical computation methods."""

    def setUp(self):
        self.h = PacketHistory()
        self.h.add(make_packet(proto="TCP", length=200))
        self.h.add(make_packet(proto="TCP", length=400))
        self.h.add(make_packet(proto="UDP", length=100))
        self.h.add(make_packet(proto="ICMP", length=64))
        self.h.add(make_packet(proto="UDP", length=300))
        self.a = Analyzer(self.h)

    def test_protocol_statistics_counts(self):
        stats = self.a.protocol_statistics()
        self.assertEqual(stats["TCP"], 2)
        self.assertEqual(stats["UDP"], 2)
        self.assertEqual(stats["ICMP"], 1)

    def test_protocol_statistics_no_other_key_when_absent(self):
        stats = self.a.protocol_statistics()
        self.assertNotIn("OTHER", stats)

    def test_total_bytes(self):
        expected = 200 + 400 + 100 + 64 + 300
        self.assertEqual(self.a.total_bytes(), expected)

    def test_average_packet_size(self):
        expected = (200 + 400 + 100 + 64 + 300) / 5
        self.assertAlmostEqual(self.a.average_packet_size(), expected, places=2)

    def test_average_packet_size_empty_history(self):
        a = Analyzer(PacketHistory())
        self.assertEqual(a.average_packet_size(), 0.0)

    def test_total_bytes_empty_history(self):
        a = Analyzer(PacketHistory())
        self.assertEqual(a.total_bytes(), 0)

    def test_summary_keys(self):
        s = self.a.summary()
        expected_keys = {
            "total_packets", "total_bytes", "average_packet_size",
            "protocol_statistics", "top_source_ips", "top_destination_ips",
        }
        self.assertEqual(set(s.keys()), expected_keys)

    def test_summary_total_packets(self):
        self.assertEqual(self.a.summary()["total_packets"], 5)


class TestAnalyzerTopTalkers(unittest.TestCase):
    """Tests for top_source_ips and top_destination_ips."""

    def setUp(self):
        self.h = PacketHistory()
        for _ in range(5):
            self.h.add(make_packet(src="10.0.0.1"))
        for _ in range(3):
            self.h.add(make_packet(src="10.0.0.2"))
        for _ in range(1):
            self.h.add(make_packet(src="10.0.0.3"))
        self.a = Analyzer(self.h)

    def test_top_source_ips_first_is_most_frequent(self):
        top = self.a.top_source_ips()
        self.assertEqual(top[0][0], "10.0.0.1")
        self.assertEqual(top[0][1], 5)

    def test_top_source_ips_count_limit(self):
        top = self.a.top_source_ips(n=2)
        self.assertEqual(len(top), 2)

    def test_top_source_ips_descending_order(self):
        top = self.a.top_source_ips()
        counts = [t[1] for t in top]
        self.assertEqual(counts, sorted(counts, reverse=True))

    def test_top_destination_ips_returns_list(self):
        top = self.a.top_destination_ips()
        self.assertIsInstance(top, list)


class TestAnalyzerFilter(unittest.TestCase):
    """Tests for the filter_packets method."""

    def setUp(self):
        self.h = PacketHistory()
        self.h.add(make_packet(src="192.168.1.1", dst="8.8.8.8", proto="TCP", length=500))
        self.h.add(make_packet(src="192.168.1.2", dst="8.8.4.4", proto="UDP", length=100))
        self.h.add(make_packet(src="10.0.0.1", dst="8.8.8.8", proto="ICMP", length=64))
        self.h.add(make_packet(src="10.0.0.2", dst="1.1.1.1", proto="TCP", length=1400))
        self.a = Analyzer(self.h)

    def test_filter_by_protocol_tcp(self):
        results = self.a.filter_packets(protocol="TCP")
        self.assertEqual(len(results), 2)
        self.assertTrue(all(p.protocol == "TCP" for p in results))

    def test_filter_by_protocol_udp(self):
        results = self.a.filter_packets(protocol="UDP")
        self.assertEqual(len(results), 1)

    def test_filter_by_src_ip_substring(self):
        results = self.a.filter_packets(src_ip="192.168")
        self.assertEqual(len(results), 2)

    def test_filter_by_dst_ip_exact(self):
        results = self.a.filter_packets(dst_ip="8.8.8.8")
        self.assertEqual(len(results), 2)

    def test_filter_by_min_size(self):
        results = self.a.filter_packets(min_size=500)
        self.assertEqual(len(results), 2)

    def test_filter_by_max_size(self):
        results = self.a.filter_packets(max_size=100)
        self.assertEqual(len(results), 2)

    def test_filter_combined_proto_and_size(self):
        results = self.a.filter_packets(protocol="TCP", min_size=1000)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].length, 1400)

    def test_filter_no_criteria_returns_all(self):
        results = self.a.filter_packets()
        self.assertEqual(len(results), 4)

    def test_filter_no_match_returns_empty(self):
        results = self.a.filter_packets(src_ip="99.99.99.99")
        self.assertEqual(results, [])


class TestAnalyzerBinarySearch(unittest.TestCase):
    """Tests for binary_search_by_timestamp."""

    def setUp(self):
        self.h = PacketHistory()
        self.base = time.time()
        for i in range(5):
            self.h.add(make_packet(ts=self.base + i))
        self.a = Analyzer(self.h)

    def test_search_existing_timestamp(self):
        idx = self.a.binary_search_by_timestamp(self.base + 2)
        self.assertGreaterEqual(idx, 0)

    def test_search_nonexistent_timestamp(self):
        idx = self.a.binary_search_by_timestamp(self.base + 999)
        self.assertEqual(idx, -1)

    def test_search_returns_correct_index(self):
        target = self.base + 0
        idx = self.a.binary_search_by_timestamp(target)
        sorted_pkts = self.h.sort_by_timestamp(ascending=True)
        self.assertEqual(sorted_pkts[idx].timestamp, target)


if __name__ == "__main__":
    unittest.main()
