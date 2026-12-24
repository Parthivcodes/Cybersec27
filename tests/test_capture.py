"""In-memory file fixtures only. No packet transmission."""
import io
import json
import struct
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from capture import capture_rows
from metadata import parse


def fixture():
    hdr = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    dns = bytes.fromhex("01000100000100000000000003616263076578616d706c650000010001")
    udp = struct.pack("!HHHH", 12345, 53, len(dns)+8, 0) + dns
    v4 = struct.pack("!BBHHHBBHII", 69, 0, 20+len(udp), 0, 0, 64, 17, 0, 0xc0000201, 0xc0000202)
    v6 = struct.pack("!IHBB", 6<<28, len(udp), 17, 64) + bytes.fromhex("20010db8"+"00"*11+"01") + bytes.fromhex("20010db8"+"00"*11+"02")
    body = hdr
    for i, (kind, ip) in enumerate([(2048, v4), (34525, v6)]):
        raw = bytes(12) + struct.pack("!H", kind) + ip + udp
        body += struct.pack("<IIII", 100+i, 0, len(raw), len(raw)) + raw
    return body


class CaptureTests(unittest.TestCase):
    def test_ip_versions_and_dns(self):
        rows, skipped = capture_rows(fixture())
        self.assertEqual(skipped, 0)
        self.assertEqual([r["source"] for r in rows], ["192.0.2.1", "2001:db8::1"])
        self.assertEqual(parse(rows[1])[0], 1)
        self.assertEqual(parse(rows[0])[1].dns_length, len("abc.example"))
        self.assertGreater(parse(rows[0])[1].dns_entropy, 2)

    def test_truncation(self):
        for data in (b"", fixture()[:-1], fixture()[:27]):
            with self.assertRaises(ValueError):
                capture_rows(data)
