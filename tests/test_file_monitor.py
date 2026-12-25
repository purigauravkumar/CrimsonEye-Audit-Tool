"""Regression tests for CrimsonEye file integrity monitoring."""

import json
import tempfile
import unittest
from pathlib import Path

from file_monitor import FileMonitor


class FileMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name) / "watched"
        self.root.mkdir()
        self.baseline = self.root / "baseline.json"
        self.monitor = FileMonitor(self.root, self.baseline)

    def write(self, relative_path, content):
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_create_baseline_and_clean_check(self):
        self.write("nested/example.txt", "original content")
        result = self.monitor.create_baseline()
        self.assertEqual(result["status"], "BASELINE CREATED")
        self.assertEqual(result["file_count"], 1)

        checked = self.monitor.check_integrity()
        self.assertEqual(checked["status"], "OK")
        self.assertEqual(checked["added"], [])
        self.assertEqual(checked["modified"], [])
        self.assertEqual(checked["deleted"], [])

    def test_detects_added_modified_and_deleted_files(self):
        self.write("modified.txt", "before")
        self.write("deleted.txt", "remove me")
        self.monitor.create_baseline()

        self.write("modified.txt", "after")
        (self.root / "deleted.txt").unlink()
        self.write("added.txt", "new file")

        result = self.monitor.check_integrity()
        self.assertEqual(result["status"], "CHANGED")
        self.assertEqual([item[0] for item in result["added"]], ["added.txt"])
        self.assertEqual([item[0] for item in result["modified"]], ["modified.txt"])
        self.assertEqual(result["deleted"], ["deleted.txt"])

    def test_baseline_is_excluded_from_its_own_hashes(self):
        self.write("data.txt", "content")
        self.monitor.create_baseline()
        raw = json.loads(self.baseline.read_text(encoding="utf-8"))
        self.assertNotIn("baseline.json", raw["files"])

    def test_missing_baseline_returns_error_status(self):
        result = self.monitor.check_integrity()
        self.assertEqual(result["status"], "ERROR")
        self.assertIn("Baseline not found", result["message"])

    def test_corrupt_baseline_returns_error_status(self):
        self.baseline.write_text("{not-json", encoding="utf-8")
        result = self.monitor.check_integrity()
        self.assertEqual(result["status"], "ERROR")
        self.assertIn("corrupted", result["message"])

    def test_invalid_digest_is_rejected(self):
        self.write("data.txt", "content")
        self.monitor.create_baseline()
        raw = json.loads(self.baseline.read_text(encoding="utf-8"))
        raw["files"]["data.txt"] = "not-a-sha256-digest"
        self.baseline.write_text(json.dumps(raw), encoding="utf-8")

        result = self.monitor.check_integrity()
        self.assertEqual(result["status"], "ERROR")
        self.assertIn("Invalid SHA-256 digest", result["message"])

    def test_baseline_for_different_root_is_rejected(self):
        self.write("data.txt", "content")
        self.monitor.create_baseline()
        raw = json.loads(self.baseline.read_text(encoding="utf-8"))
        raw["root"] = str(self.root.parent / "another-root")
        self.baseline.write_text(json.dumps(raw), encoding="utf-8")

        result = self.monitor.check_integrity()
        self.assertEqual(result["status"], "ERROR")
        self.assertIn("different audit directory", result["message"])


if __name__ == "__main__":
    unittest.main()
