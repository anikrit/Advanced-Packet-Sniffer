"""
test_packet_model.py
--------------------
Unit tests for the Packet model class.
"""

import time
import unittest
import sys
import os

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from packet_model import Packet


class TestPacketCreation(unittest.TestCase):
    """Tests for Packet instantiation and attribute access."""

    def setUp(self):
        """Create a standard test packet."""
        self.ts = time.time()
        self.packet = Packet(
            src_ip="192.168.1.1",
            dst_ip="8.8.8.8",
            protocol="tcp",
            length=512,
            timestamp=self.ts,
            raw_summary="Test packet",
        )

    def test_src_ip_stored(self):
        """Source IP should be stored correctly."""
        self.assertEqual(self.packet.src_ip, "192.168.1.1")

    def test_dst_ip_stored(self):
        """Destination IP should be stored correctly."""
        self.assertEqual(self.packet.dst_ip, "8.8.8.8")

    def test_protocol_uppercased(self):
        """Protocol should be stored in upper case regardless of input."""
        self.assertEqual(self.packet.protocol, "TCP")

    def test_length_stored(self):
        """Packet length should be stored as provided."""
        self.assertEqual(self.packet.length, 512)

    def test_timestamp_stored(self):
        """Timestamp should match what was passed in."""
        self.assertAlmostEqual(self.packet.timestamp, self.ts, places=3)

    def test_raw_summary_stored(self):
        """Raw summary should be stored verbatim."""
        self.assertEqual(self.packet.raw_summary, "Test packet")

    def test_default_timestamp(self):
        """When no timestamp is supplied, it should default to current time."""
        before = time.time()
        p = Packet("1.2.3.4", "5.6.7.8", "UDP", 64)
        after = time.time()
        self.assertGreaterEqual(p.timestamp, before)
        self.assertLessEqual(p.timestamp, after)

    def test_to_dict_keys(self):
        """to_dict should return all expected keys."""
        d = self.packet.to_dict()
        expected_keys = {"src_ip", "dst_ip", "protocol", "length",
                         "timestamp", "raw_summary"}
        self.assertEqual(set(d.keys()), expected_keys)

    def test_to_dict_values(self):
        """to_dict values should match the packet attributes."""
        d = self.packet.to_dict()
        self.assertEqual(d["src_ip"], "192.168.1.1")
        self.assertEqual(d["protocol"], "TCP")
        self.assertEqual(d["length"], 512)

    def test_formatted_time_string(self):
        """formatted_time should return a non-empty string."""
        ft = self.packet.formatted_time()
        self.assertIsInstance(ft, str)
        self.assertTrue(len(ft) > 0)

    def test_repr_contains_ips(self):
        """__repr__ should mention the source and destination IPs."""
        r = repr(self.packet)
        self.assertIn("192.168.1.1", r)
        self.assertIn("8.8.8.8", r)

    def test_equality_same_fields(self):
        """Two packets with identical fields should be equal."""
        p2 = Packet("192.168.1.1", "8.8.8.8", "TCP", 512, self.ts, "Test packet")
        self.assertEqual(self.packet, p2)

    def test_inequality_different_length(self):
        """Packets differing only in length should not be equal."""
        p2 = Packet("192.168.1.1", "8.8.8.8", "TCP", 256, self.ts)
        self.assertNotEqual(self.packet, p2)

    def test_equality_with_non_packet(self):
        """Comparing a Packet with a non-Packet should return False."""
        self.assertNotEqual(self.packet, "not a packet")


class TestPacketProtocolNormalisation(unittest.TestCase):
    """Tests for protocol string normalisation."""

    def test_lowercase_tcp(self):
        p = Packet("1.1.1.1", "2.2.2.2", "tcp", 100)
        self.assertEqual(p.protocol, "TCP")

    def test_lowercase_udp(self):
        p = Packet("1.1.1.1", "2.2.2.2", "udp", 100)
        self.assertEqual(p.protocol, "UDP")

    def test_mixed_case_icmp(self):
        p = Packet("1.1.1.1", "2.2.2.2", "IcMp", 100)
        self.assertEqual(p.protocol, "ICMP")

    def test_other_protocol(self):
        p = Packet("1.1.1.1", "2.2.2.2", "other", 100)
        self.assertEqual(p.protocol, "OTHER")


if __name__ == "__main__":
    unittest.main()
