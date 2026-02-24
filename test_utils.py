"""
test_utils.py
-------------
Unit tests for utility functions in utils.py.
"""

import unittest
import sys
import os
import time

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from utils import (
    get_protocol_name,
    format_bytes,
    format_timestamp,
    packet_to_display_row,
    get_available_interfaces,
)
from packet_model import Packet


class TestGetProtocolName(unittest.TestCase):
    """Tests for get_protocol_name helper."""

    def test_tcp(self):
        self.assertEqual(get_protocol_name(6), "TCP")

    def test_udp(self):
        self.assertEqual(get_protocol_name(17), "UDP")

    def test_icmp(self):
        self.assertEqual(get_protocol_name(1), "ICMP")

    def test_unknown_returns_other(self):
        self.assertEqual(get_protocol_name(255), "OTHER")

    def test_zero_returns_other(self):
        self.assertEqual(get_protocol_name(0), "OTHER")


class TestFormatBytes(unittest.TestCase):
    """Tests for format_bytes helper."""

    def test_bytes_unit(self):
        self.assertIn("B", format_bytes(500))
        self.assertNotIn("KB", format_bytes(500))

    def test_kilobytes_unit(self):
        result = format_bytes(2048)
        self.assertIn("KB", result)

    def test_megabytes_unit(self):
        result = format_bytes(2 * 1024 * 1024)
        self.assertIn("MB", result)

    def test_gigabytes_unit(self):
        result = format_bytes(2 * 1024 ** 3)
        self.assertIn("GB", result)

    def test_zero_bytes(self):
        self.assertEqual(format_bytes(0), "0 B")

    def test_exact_kilobyte(self):
        result = format_bytes(1024)
        self.assertIn("1.00 KB", result)


class TestFormatTimestamp(unittest.TestCase):
    """Tests for format_timestamp helper."""

    def test_returns_string(self):
        result = format_timestamp(time.time())
        self.assertIsInstance(result, str)

    def test_format_length(self):
        """Expected format: YYYY-MM-DD HH:MM:SS (19 characters)."""
        result = format_timestamp(time.time())
        self.assertEqual(len(result), 19)

    def test_contains_dash_and_colon(self):
        result = format_timestamp(time.time())
        self.assertIn("-", result)
        self.assertIn(":", result)


class TestPacketToDisplayRow(unittest.TestCase):
    """Tests for packet_to_display_row helper."""

    def setUp(self):
        self.p = Packet("10.0.0.1", "10.0.0.2", "TCP", 256, timestamp=time.time())

    def test_returns_tuple(self):
        row = packet_to_display_row(self.p)
        self.assertIsInstance(row, tuple)

    def test_tuple_has_five_elements(self):
        row = packet_to_display_row(self.p)
        self.assertEqual(len(row), 5)

    def test_contains_src_ip(self):
        row = packet_to_display_row(self.p)
        self.assertIn("10.0.0.1", row)

    def test_contains_dst_ip(self):
        row = packet_to_display_row(self.p)
        self.assertIn("10.0.0.2", row)

    def test_contains_protocol(self):
        row = packet_to_display_row(self.p)
        self.assertIn("TCP", row)

    def test_length_is_string(self):
        row = packet_to_display_row(self.p)
        # Length element should be a string representation
        self.assertEqual(row[4], "256")


class TestGetAvailableInterfaces(unittest.TestCase):
    """Tests for get_available_interfaces helper."""

    def test_returns_list(self):
        interfaces = get_available_interfaces()
        self.assertIsInstance(interfaces, list)

    def test_list_is_non_empty(self):
        interfaces = get_available_interfaces()
        self.assertGreater(len(interfaces), 0)

    def test_elements_are_strings(self):
        for iface in get_available_interfaces():
            self.assertIsInstance(iface, str)


if __name__ == "__main__":
    unittest.main()
