"""Tests for xmss_index: which one-time key a signature claims to be for."""

import unittest

from hbs_guard.parse import ParseError, xmss_index


class XmssIndexTest(unittest.TestCase):
    def test_a_plain_xmss_signature_reads_its_index_from_the_first_four_bytes(self):
        self.assertEqual(xmss_index(bytes([0, 0, 1, 7]) + b"\x00" * 40), 263)

    def test_the_index_is_read_as_unsigned_big_endian(self):
        self.assertEqual(xmss_index(bytes([255, 255, 255, 255]) + b"\x00" * 8), 0xFFFFFFFF)

    def test_xmss_mt_without_a_height_is_refused_rather_than_guessed(self):
        with self.assertRaises(ParseError):
            xmss_index(b"\x00" * 40, mt=True)

    def test_xmss_mt_reads_the_index_length_the_height_asks_for(self):
        # height 20 needs three index bytes, so the index is 0x010203
        self.assertEqual(xmss_index(bytes([1, 2, 3]) + b"\x00" * 40, height=20, mt=True), 0x010203)

    def test_a_truncated_xmss_mt_signature_is_refused(self):
        with self.assertRaises(ParseError):
            xmss_index(b"\x01", height=20, mt=True)


if __name__ == "__main__":
    unittest.main()
