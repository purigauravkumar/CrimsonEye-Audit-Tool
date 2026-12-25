"""Regression tests for CrimsonEye's TCP connect scanner."""

import errno
import socket
import unittest
from unittest.mock import patch

from network_scanner import NetworkScanner


class NetworkScannerTests(unittest.TestCase):
    def test_rejects_invalid_port_ranges(self):
        with self.assertRaises(ValueError):
            NetworkScanner(start_port=0)
        with self.assertRaises(ValueError):
            NetworkScanner(end_port=65536)
        with self.assertRaises(ValueError):
            NetworkScanner(start_port=100, end_port=99)

    def test_rejects_invalid_timeout_and_worker_count(self):
        with self.assertRaises(ValueError):
            NetworkScanner(timeout=0.01)
        with self.assertRaises(ValueError):
            NetworkScanner(timeout=31)
        with self.assertRaises(ValueError):
            NetworkScanner(workers=0)
        with self.assertRaises(ValueError):
            NetworkScanner(workers=257)

    @patch("network_scanner.socket.create_connection")
    def test_open_port_is_reported(self, create_connection):
        scanner = NetworkScanner(target="127.0.0.1", start_port=8080, end_port=8080)
        port, is_open, error = scanner._scan_one(8080)
        self.assertEqual(port, 8080)
        self.assertTrue(is_open)
        self.assertIsNone(error)
        create_connection.assert_called_once_with(("127.0.0.1", 8080), timeout=0.5)

    @patch("network_scanner.socket.create_connection", side_effect=ConnectionRefusedError(errno.ECONNREFUSED, "connection refused"))
    def test_refused_connection_is_a_closed_port_not_an_error(self, _create_connection):
        scanner = NetworkScanner(start_port=22, end_port=22)
        port, is_open, error = scanner._scan_one(22)
        self.assertEqual(port, 22)
        self.assertFalse(is_open)
        self.assertIsNone(error)

    @patch("network_scanner.socket.create_connection", side_effect=socket.timeout())
    def test_timeout_is_a_closed_port_not_an_error(self, _create_connection):
        scanner = NetworkScanner(start_port=443, end_port=443)
        port, is_open, error = scanner._scan_one(443)
        self.assertEqual(port, 443)
        self.assertFalse(is_open)
        self.assertIsNone(error)

    @patch("network_scanner.socket.create_connection", side_effect=socket.gaierror("name lookup failed"))
    def test_hostname_error_is_reported(self, _create_connection):
        scanner = NetworkScanner(target="invalid.example", start_port=80, end_port=80)
        port, is_open, error = scanner._scan_one(80)
        self.assertEqual(port, 80)
        self.assertFalse(is_open)
        self.assertIn("DNS/hostname error", error)

    def test_scan_submits_only_bounded_batches(self):
        batch_sizes = []

        class RecordingExecutor:
            def __init__(self, max_workers, thread_name_prefix):
                self.max_workers = max_workers

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def map(self, function, iterable):
                items = list(iterable)
                batch_sizes.append(len(items))
                return map(function, items)

        scanner = NetworkScanner(
            target="127.0.0.1",
            start_port=1000,
            end_port=1006,
            workers=3,
        )

        with patch("network_scanner.concurrent.futures.ThreadPoolExecutor", RecordingExecutor):
            with patch.object(scanner, "_scan_one", side_effect=lambda port: (port, False, None)):
                result = scanner.scan()

        self.assertEqual(batch_sizes, [3, 3, 1])
        self.assertLessEqual(max(batch_sizes), scanner.workers)
        self.assertEqual(result["open_ports"], [])
        self.assertEqual(result["errors"], [])


if __name__ == "__main__":
    unittest.main()
