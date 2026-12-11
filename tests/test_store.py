from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from store import Endpoints, Usage


class UsageTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "usage.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_missing_file_starts_at_zero(self) -> None:
        usage = Usage(self.path)
        self.assertEqual((usage.requests, usage.total_bytes, usage.seconds), (0, 0, 0.0))

    def test_roundtrip(self) -> None:
        usage = Usage(self.path)
        usage.add(3, 100, 200)
        usage.add_duration(12.5)
        usage.save(force=True)

        again = Usage(self.path)
        self.assertEqual(again.requests, 3)
        self.assertEqual(again.bytes_up, 100)
        self.assertEqual(again.bytes_down, 200)
        self.assertEqual(again.total_bytes, 300)
        self.assertAlmostEqual(again.seconds, 12.5)
        self.assertGreater(again.since, 0)

    def test_increments_accumulate(self) -> None:
        usage = Usage(self.path)
        usage.add(1, 1, 1)
        usage.add(2, 2, 2)
        self.assertEqual((usage.requests, usage.total_bytes), (3, 6))

    def test_negative_input_is_clamped(self) -> None:
        usage = Usage(self.path)
        usage.add(-5, -5, -5)
        self.assertEqual((usage.requests, usage.total_bytes), (0, 0))
        usage.add_duration(-1)
        self.assertEqual(usage.seconds, 0)

    def test_corrupt_file_is_ignored(self) -> None:
        self.path.write_text("{not json", encoding="utf-8")
        usage = Usage(self.path)
        self.assertEqual(usage.requests, 0)

    def test_wrong_types_are_ignored(self) -> None:
        self.path.write_text(json.dumps({"requests": "many"}), encoding="utf-8")
        usage = Usage(self.path)
        self.assertEqual(usage.requests, 0)

    def test_no_temp_file_left_behind(self) -> None:
        usage = Usage(self.path)
        usage.add(1, 1, 1)
        usage.save(force=True)
        self.assertFalse(Path(f"{self.path}.tmp").exists())


class EndpointsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "endpoints.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_add_and_reload(self) -> None:
        endpoints = Endpoints(self.path)
        endpoints.add("GitHub.com")
        endpoints.save(force=True)
        self.assertEqual(Endpoints(self.path).hosts(), ["github.com"])

    def test_duplicates_collapse(self) -> None:
        endpoints = Endpoints(self.path)
        endpoints.add("a.github.com")
        endpoints.add("a.github.com.")
        self.assertEqual(endpoints.hosts(), ["a.github.com"])

    def test_corrupt_file_is_ignored(self) -> None:
        self.path.write_text("[]", encoding="utf-8")
        self.assertEqual(Endpoints(self.path).hosts(), [])


if __name__ == "__main__":
    unittest.main()
